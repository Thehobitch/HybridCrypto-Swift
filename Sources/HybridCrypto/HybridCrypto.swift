// SPDX-FileCopyrightText: © 2026 Hybrid Crypto Example
// SPDX-License-Identifier: MIT

import Foundation
import CryptoKit

// MARK: - Design Requirements
/// Core requirements for this hybrid cryptographic software:
///
/// 1. Efficiency
///    - Minimize allocations and copies of key material and signatures.
///    - Prefer fixed-size operations and avoid unnecessary intermediate structures.
///    - Keep the hot path (sign/verify) as thin as possible.
///    - Support hardware-accelerated paths (CryptoKit, nShield FPGA/PQC) without extra abstraction cost.
///
/// 2. Simplicity
///    - Small, obvious API surface.
///    - One clear way to do hybrid sign/verify/keygen.
///    - Drivers are optional; the default path stays local and direct.
///    - No configuration ceremony for common use cases.
///    - Code should be readable in a single pass.

// MARK: - Core Types (kept minimal)
public struct HybridSignature {
    public let pqSignature: Data
    public let classicalSignature: Data
    public let message: Data
    public let algorithm: String

    public var combined: Data { pqSignature + classicalSignature }

    public init(pqSignature: Data, classicalSignature: Data, message: Data, algorithm: String) {
        self.pqSignature = pqSignature
        self.classicalSignature = classicalSignature
        self.message = message
        self.algorithm = algorithm
    }
}

public struct HybridKeyHandle {
    public let identifier: String
    public let classicalPublic: Data
    public let pqPublic: Data

    public init(identifier: String, classicalPublic: Data, pqPublic: Data) {
        self.identifier = identifier
        self.classicalPublic = classicalPublic
        self.pqPublic = pqPublic
    }
}

// MARK: - Errors
public enum CryptoError: Error, LocalizedError {
    case keyNotFound(identifier: String)
    case invalidKeyMaterial
    case unsupportedAlgorithm(String)
    case signatureVerificationFailed
    case backendNotImplemented(String)
    case networkError(Error)
    case invalidEndpoint

    public var errorDescription: String? {
        switch self {
        case .keyNotFound(let id): return "Key not found: \(id)"
        case .invalidKeyMaterial: return "Invalid key material"
        case .unsupportedAlgorithm(let alg): return "Unsupported algorithm: \(alg)"
        case .signatureVerificationFailed: return "Signature verification failed"
        case .backendNotImplemented(let detail): return "Backend not implemented: \(detail)"
        case .networkError(let err): return "Network error: \(err.localizedDescription)"
        case .invalidEndpoint: return "Invalid endpoint URL"
        }
    }
}

// MARK: - Simple Direct API (default, most efficient path)
/// Prefer this for local use. Zero driver overhead.
@available(iOS 26.0, macOS 26.0, macCatalyst 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
public struct HybridCrypto {
    public static let algorithm = "ECDSA-P256+ML-DSA-65"
    private let driver: any CryptoDriver

    /// Driver-backed operations are explicitly selected; static operations stay local.
    public init(driver: any CryptoDriver) {
        self.driver = driver
    }

    public func generateKeyPair() throws -> HybridKeyHandle {
        try driver.generateHybridKeyPair()
    }

    public func sign(key: HybridKeyHandle, message: Data) throws -> HybridSignature {
        try driver.hybridSign(identifier: key.identifier, message: message)
    }

    /// Verify locally with trusted public keys, including signatures from remote drivers.
    public func verify(_ signature: HybridSignature, message: Data,
                       key: HybridKeyHandle) throws -> Bool {
        try Self.verify(signature, message: message,
                        classicalPublic: P256.Signing.PublicKey(rawRepresentation: key.classicalPublic),
                        pqPublic: MLDSA65.PublicKey(rawRepresentation: key.pqPublic))
    }

    /// Generate a hybrid key pair (P-256 ECDSA + ML-DSA-65).
    public static func generateKeyPair() throws -> (classical: P256.Signing.PrivateKey, pq: MLDSA65.PrivateKey) {
        (P256.Signing.PrivateKey(), try MLDSA65.PrivateKey())
    }

    /// Hybrid sign. Both signatures are produced; verification requires both.
    public static func sign(message: Data,
                            classicalKey: P256.Signing.PrivateKey,
                            pqKey: MLDSA65.PrivateKey) throws -> HybridSignature {
        let pqSig = try pqKey.signature(for: message)
        let ecSig = try classicalKey.signature(for: message).rawRepresentation
        return HybridSignature(
            pqSignature: pqSig,
            classicalSignature: ecSig,
            message: message,
            algorithm: Self.algorithm
        )
    }

    /// Hybrid verify. Returns true only if both classical and PQC signatures are valid.
    public static func verify(_ signature: HybridSignature,
                              message: Data,
                              classicalPublic: P256.Signing.PublicKey,
                              pqPublic: MLDSA65.PublicKey) throws -> Bool {
        guard signature.algorithm == Self.algorithm,
              signature.message == message,
              !signature.pqSignature.isEmpty,
              signature.classicalSignature.count == 64 else { return false }
        let isValidPQ = pqPublic.isValidSignature(signature.pqSignature, for: message)
        let ecSig = try P256.Signing.ECDSASignature(rawRepresentation: signature.classicalSignature)
        let isValidEC = classicalPublic.isValidSignature(ecSig, for: message)
        return isValidPQ && isValidEC
    }
}

// MARK: - Optional Driver Protocol (for HSM / remote backends)
/// Use only when you need a remote HSM. Kept minimal to preserve simplicity.
public protocol CryptoDriver {
    func generateHybridKeyPair() throws -> HybridKeyHandle
    func hybridSign(identifier: String, message: Data) throws -> HybridSignature
    func hybridVerify(classicalPublic: Data, pqPublic: Data, signature: HybridSignature, message: Data) throws -> Bool
    var name: String { get }
}

// MARK: - nShield REST Driver (skeleton for Web Services Option Pack)
/// Interface for Entrust nShield HSM via WSOP REST API.
/// Requires mutual TLS client certificate authentication.
/// See: https://nshielddocs.entrust.com/wsop-docs/user-guide/rest-api.html
///
/// Typical endpoints:
/// - POST /crypto/v1/sign  {kid, alg, payload (base64url)}
/// - POST /km/v1/keys      (key creation)
/// Hybrid may require two sequential signs or a composite algorithm if supported in your firmware.
public final class NShieldRESTDriver: CryptoDriver {
    public let name = "nShield-REST"
    private let baseURL: URL
    // TODO: Inject URLSession configured with client identity (mutual TLS)
    // private let session: URLSession

    public init(baseURL: URL) throws {
        guard baseURL.scheme?.lowercased() == "https",
              let host = baseURL.host, !host.isEmpty,
              baseURL.user == nil, baseURL.password == nil else {
            throw CryptoError.invalidEndpoint
        }
        self.baseURL = baseURL
    }

    public func generateHybridKeyPair() throws -> HybridKeyHandle {
        // TODO: POST /km/v1/keys for ECDSA-P256 and ML-DSA-65 (or hybrid if available)
        // Return HybridKeyHandle with the resulting kid and public key bytes
        throw CryptoError.backendNotImplemented("nShield key generation via WSOP not yet wired")
    }

    public func hybridSign(identifier: String, message: Data) throws -> HybridSignature {
        // TODO: POST /crypto/v1/sign twice (once for each algorithm) or once if composite supported
        // payload = message.base64EncodedString()  (or base64url)
        // alg = "ES256" for P-256, appropriate ML-DSA identifier for PQ
        throw CryptoError.backendNotImplemented("nShield hybrid sign via WSOP not yet wired")
    }

    public func hybridVerify(classicalPublic: Data, pqPublic: Data,
                             signature: HybridSignature, message: Data) throws -> Bool {
        // Verification can stay local (preferred) or use /crypto/v1/verify
        throw CryptoError.backendNotImplemented("nShield verify not required; use local HybridCrypto.verify")
    }
}

// MARK: - Implemented local capabilities
public enum SupportedAlgorithms {
    public static let classical = ["ECDSA-P256"]
    public static let postQuantum = ["ML-DSA-65"]
    public static let hybrid = ["ECDSA-P256+ML-DSA-65"]
}
