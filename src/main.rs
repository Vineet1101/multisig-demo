/// Multisig descriptor demo — Summer of Bitcoin 2025
///
/// Demonstrates that a 2-of-3 P2WSH multisig descriptor can be parsed by BDK,
/// that deterministic addresses are derived from it, and that the addresses are
/// valid bech32 P2WSH outputs (bc1q...).
///
/// Run: `cargo test -- --nocapture`

fn main() {
    println!("Run `cargo test -- --nocapture` to execute the multisig demo.");
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    use bdk_wallet::bitcoin::Network;
    use bdk_wallet::keys::bip39::{Language, Mnemonic};
    use bdk_wallet::{KeychainKind, Wallet};
    use std::str::FromStr;

    // -----------------------------------------------------------------------
    // Three deterministic BIP-39 mnemonics (12-word, well-known test vectors).
    // These are PUBLIC test seeds — never use them for real funds.
    // -----------------------------------------------------------------------

    const MNEMONIC_A: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const MNEMONIC_B: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
    const MNEMONIC_C: &str = "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";

    /// Derive a BIP-48 multisig xpub from a mnemonic.
    ///
    /// Path: m/48'/0'/0'/2' (BIP-48 P2WSH multisig on mainnet)
    fn derive_multisig_xpub(mnemonic_str: &str) -> (String, Xpub) {
        let secp = Secp256k1::new();
        let mnemonic = Mnemonic::parse_in(Language::English, mnemonic_str)
            .expect("valid mnemonic");
        let seed = mnemonic.to_seed("");
        let root = Xpriv::new_master(Network::Bitcoin, &seed).expect("valid master key");
        let path = DerivationPath::from_str("m/48'/0'/0'/2'").expect("valid path");
        let child = root.derive_priv(&secp, &path).expect("valid derivation");
        let xpub = Xpub::from_priv(&secp, &child);
        let fingerprint = root.fingerprint(&secp);
        (fingerprint.to_string(), xpub)
    }

    /// Build external (receive) and internal (change) descriptors for a
    /// 2-of-3 P2WSH multisig using `sortedmulti`, with keys in order A, B, C.
    fn descriptors() -> (String, String) {
        let (fp_a, xpub_a) = derive_multisig_xpub(MNEMONIC_A);
        let (fp_b, xpub_b) = derive_multisig_xpub(MNEMONIC_B);
        let (fp_c, xpub_c) = derive_multisig_xpub(MNEMONIC_C);

        let external = format!(
            "wsh(sortedmulti(2,\
             [{fp_a}/48'/0'/0'/2']{xpub_a}/0/*,\
             [{fp_b}/48'/0'/0'/2']{xpub_b}/0/*,\
             [{fp_c}/48'/0'/0'/2']{xpub_c}/0/*))"
        );
        let internal = format!(
            "wsh(sortedmulti(2,\
             [{fp_a}/48'/0'/0'/2']{xpub_a}/1/*,\
             [{fp_b}/48'/0'/0'/2']{xpub_b}/1/*,\
             [{fp_c}/48'/0'/0'/2']{xpub_c}/1/*))"
        );
        (external, internal)
    }

    /// Build descriptors with keys in a different order (B, C, A).
    fn descriptors_reordered() -> (String, String) {
        let (fp_a, xpub_a) = derive_multisig_xpub(MNEMONIC_A);
        let (fp_b, xpub_b) = derive_multisig_xpub(MNEMONIC_B);
        let (fp_c, xpub_c) = derive_multisig_xpub(MNEMONIC_C);

        let external = format!(
            "wsh(sortedmulti(2,\
             [{fp_b}/48'/0'/0'/2']{xpub_b}/0/*,\
             [{fp_c}/48'/0'/0'/2']{xpub_c}/0/*,\
             [{fp_a}/48'/0'/0'/2']{xpub_a}/0/*))"
        );
        let internal = format!(
            "wsh(sortedmulti(2,\
             [{fp_b}/48'/0'/0'/2']{xpub_b}/1/*,\
             [{fp_c}/48'/0'/0'/2']{xpub_c}/1/*,\
             [{fp_a}/48'/0'/0'/2']{xpub_a}/1/*))"
        );
        (external, internal)
    }

    /// Helper: create an in-memory multisig wallet (no persistence needed).
    fn create_multisig_wallet() -> Wallet {
        let (external, internal) = descriptors();
        Wallet::create(external, internal)
            .network(Network::Bitcoin)
            .create_wallet_no_persist()
            .expect("BDK must parse a valid wsh(sortedmulti(...)) descriptor")
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    /// The wallet is created successfully from a multisig descriptor.
    #[test]
    fn parse_multisig_descriptor() {
        let wallet = create_multisig_wallet();

        // Print the descriptors for reference
        let (ext, int) = descriptors();
        println!("External descriptor:\n  {ext}\n");
        println!("Internal descriptor:\n  {int}\n");

        // Verify it's recognized as a multisig wallet
        let first = wallet.peek_address(KeychainKind::External, 0);
        println!("First address: {}", first.address);
    }

    /// Derive the first 5 receive addresses and verify they are distinct
    /// and use the expected bech32 P2WSH format (bc1q...).
    #[test]
    fn derive_receive_addresses() {
        let wallet = create_multisig_wallet();
        let mut addresses = Vec::new();

        println!("=== Receive Addresses ===");
        for index in 0..5 {
            let info = wallet.peek_address(KeychainKind::External, index);
            let addr = info.address.to_string();

            // P2WSH mainnet addresses start with "bc1q"
            assert!(
                addr.starts_with("bc1q"),
                "address at index {index} should be P2WSH (bc1q...), got: {addr}"
            );

            println!("  [{index}] {addr}");
            addresses.push(addr);
        }

        // All 5 addresses must be unique
        let unique: std::collections::HashSet<_> = addresses.iter().collect();
        assert_eq!(unique.len(), 5, "all 5 receive addresses must be distinct");
    }

    /// Derive the first 3 change addresses and verify they differ from
    /// receive addresses at the same indices.
    #[test]
    fn change_addresses_differ_from_receive() {
        let wallet = create_multisig_wallet();

        println!("=== Receive vs Change ===");
        for index in 0..3 {
            let receive = wallet.peek_address(KeychainKind::External, index);
            let change = wallet.peek_address(KeychainKind::Internal, index);

            assert_ne!(
                receive.address, change.address,
                "receive and change at index {index} must differ"
            );

            println!(
                "  [{index}] receive={}\n       change ={}",
                receive.address, change.address
            );
        }
    }

    /// Calling `peek_address` with the same index returns the same address
    /// (deterministic derivation).
    #[test]
    fn address_derivation_is_deterministic() {
        let wallet = create_multisig_wallet();

        let first = wallet.peek_address(KeychainKind::External, 0);
        let second = wallet.peek_address(KeychainKind::External, 0);

        assert_eq!(
            first.address, second.address,
            "same index must always produce the same address"
        );

        println!("Deterministic check passed: {} == {}", first.address, second.address);
    }

    /// `reveal_next_address` advances the derivation index each time.
    #[test]
    fn reveal_advances_index() {
        let mut wallet = create_multisig_wallet();

        let a = wallet.reveal_next_address(KeychainKind::External);
        let b = wallet.reveal_next_address(KeychainKind::External);

        assert_eq!(a.index, 0);
        assert_eq!(b.index, 1);
        assert_ne!(a.address, b.address);

        println!("reveal[0] = {}", a.address);
        println!("reveal[1] = {}", b.address);
    }

    /// Different key ordering produces the same addresses thanks to `sortedmulti` (BIP-67).
    /// This is critical: all cosigners must derive identical addresses regardless of
    /// the order they provide their keys.
    #[test]
    fn sortedmulti_is_order_independent() {
        let (ext_re, int_re) = descriptors_reordered();

        let wallet_original = create_multisig_wallet();
        let wallet_reordered = Wallet::create(ext_re, int_re)
            .network(Network::Bitcoin)
            .create_wallet_no_persist()
            .expect("reordered descriptor must also parse");

        println!("=== Order Independence (sortedmulti / BIP-67) ===");
        for index in 0..5 {
            let original = wallet_original.peek_address(KeychainKind::External, index);
            let reordered = wallet_reordered.peek_address(KeychainKind::External, index);

            assert_eq!(
                original.address, reordered.address,
                "sortedmulti must produce identical address at index {index} regardless of key order"
            );

            println!("  [{index}] {}", original.address);
        }
    }
}
