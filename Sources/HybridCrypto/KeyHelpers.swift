import Foundation
import CryptoKit

/// Helpers for exporting and importing hybrid key material.
/// Useful for persistence outside of LocalCryptoDriver's in-memory store.
@available(iOS 26.0, macOS 26.0, macCatalyst 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
extension HybridCrypto {
    /// Export a classical private key as raw Data (secure storage recommended).
    public static func exportClassicalPrivate(_ key: P256.Signing.PrivateKey) -> Data {
        key.rawRepresentation
    }

    /// Export a PQ private key seed or representation (ML-DSA-65 uses seed in some APIs).
    public static func exportPQPrivate(_ key: MLDSA65.PrivateKey) -> Data {
        // Note: CryptoKit MLDSA65.PrivateKey may expose seedRepresentation or dataRepresentation
        // Adjust based on exact CryptoKit surface in your SDK.
        key.rawRepresentation // fallback; prefer seed if available
    }

    /// Import classical private key.
    public static func importClassicalPrivate(_ data: Data) throws -> P256.Signing.PrivateKey {
        try P256.Signing.PrivateKey(rawRepresentation: data)
    }

    /// Import PQ private key.
    public static func importPQPrivate(_ data: Data) throws -> MLDSA65.PrivateKey {
        try MLDSA65.PrivateKey(rawRepresentation: data)
    }
}
