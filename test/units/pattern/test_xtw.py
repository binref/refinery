from .. import TestUnitBase


class TestXTW(TestUnitBase):

    def test_extract_bitcoin_address(self):
        btc = b'1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'
        data = b'Send payment to ' + btc + b' please.'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {btc: 'BTC'})

    def test_no_wallet_found(self):
        unit = self.load()
        data = b'This text contains no wallet addresses at all.'
        results = data | unit | []
        self.assertEqual(len(results), 0)

    def test_extract_eip55_checksum_address(self):
        unit = self.load()
        eth = b'0xd038B95D09831Fe264F0e357Ff9B4B745C0daa1C'
        data = b'pay to ' + eth + b' now'
        results = data | unit | {bytes}
        self.assertIn(eth, results)

    def test_extract_litecoin_bech32_address(self):
        unit = self.load()
        ltc = b'ltc1qc99jrz7rvshd63ksryxedv5gk4nh0s4vup304n'
        data = b'pay to ' + ltc + b' now'
        results = data | unit | {bytes}
        self.assertIn(ltc, results)

    def test_solana_does_not_steal_other_formats(self):
        unit = self.load()
        addresses = {
            b'TQvf32i7Z4tFT2BQ2nqryKqzKDKQciEMc2' : 'TRON',
            b'rD9oqq555eqnsQqKFbaAjpirMmStcTrEtY' : 'XRP',
            b't1dhxHAe1HVemR312nwKDBYJpzK6RYh8UM4' : 'ZCASH',
        }
        data = b'\n'.join(addresses)
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | unit}
        self.assertEqual(labels, dict(addresses))

    def test_invalid_checksum_is_dropped(self):
        valid = b'3AZ33zG5Z3ECDyFSvUJeGWkK3jrc1yR6GR'
        broken = valid[:-1] + (b'A' if valid[-1:] != b'A' else b'B')
        data = b'send to ' + broken + b' now'
        self.assertEqual(data | self.load() | {bytes}, set())

    def test_bare_evm_address_labeled_eth(self):
        eth = b'0xd038B95D09831Fe264F0e357Ff9B4B745C0daa1C'
        data = b'pay to ' + eth + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {eth: 'ETH'})

    def test_ripple_address_survives_validation(self):
        xrp = b'rD9oqq555eqnsQqKFbaAjpirMmStcTrEtY'
        data = b'wallet ' + xrp + b' end'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {xrp: 'XRP'})

    def test_taproot_address_labeled_btc(self):
        btc = b'bc1p83n3au0rjylefxq2nc2xh2y4jzz4pm6zxj4mw5pagdjjr2a9f36s6jjnnu'
        data = b'pay to ' + btc + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {btc: 'BTC'})

    def test_ronin_mixed_case_address_labeled_ronin(self):
        ronin = b'ronin:d038B95D09831Fe264F0e357Ff9B4B745C0daa1C'
        data = b'pay to ' + ronin + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {ronin: 'RONIN'})

    def test_wif_private_key_labeled_wif(self):
        wif = b'5JuW2AMDYu4xVwRG9DZW18VbzQrGcd5RCgb99sS6ehJsNQXu5b9'
        data = b'key ' + wif + b' end'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {wif: 'WIF'})

    def test_tezos_address_labeled_xtz(self):
        xtz = b'tz1gvF4cD2dDtqitL3ZTraggSR1Mju2BKFEM'
        data = b'pay to ' + xtz + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {xtz: 'XTZ'})

    def test_algorand_address_labeled_algo(self):
        algo = b'PNWOET7LLOWMBMLE4KOCELCX6X3D3Q4H2Q4QJASYIEOF7YIPPQBG3YQ5YI'
        data = b'pay to ' + algo + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {algo: 'ALGO'})

    def test_zcash_shielded_addresses_labeled_zcash(self):
        sapling = b'zs1qqqqqqqqqqqqqqqqqqcguyvaw2vjk4sdyeg0lc970u659lvhqq7t0np6hlup5lusxle75c8v35z'
        unified = (
            b'u136t3z6j7492mxnffjkzs5wsrqwdzkjks4luu7nnzlfc70ztp9lzzuc3e9xvlzas62vrymdnnch3hnghquxwmfvsdu4f4jdka'
            b'dve57c25kjrg38549nmq7ks30tapnp8ldm480ad0lqkkt3fw8sg95p66lqschwxk')
        bad = sapling[:-1] + b'q'
        data = b'pay to ' + sapling + b' or ' + unified + b' but not ' + bad + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {sapling: 'ZCASH', unified: 'ZCASH'})

    def test_nano_address_labeled_xno(self):
        xno = b'nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3'
        xrb = b'xrb_1111111111111111111111111111111111111111111111111111hifc8npp'
        bad = xno[:-1] + b'4'
        data = b'pay to ' + xno + b' or ' + xrb + b' but not ' + bad + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {xno: 'XNO', xrb: 'XNO'})

    def test_cardano_shelley_addresses_labeled_ada(self):
        base = b'addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3x'
        pointer = b'addr1gx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer5pnz75xxcrzqf96k'
        enterprise = b'addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzers66hrl8'
        testnet_base = b'addr_test1qz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgs68faae'
        testnet_pointer = b'addr_test1gz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer5pnz75xxcrdw5vky'
        testnet_enterprise = b'addr_test1vz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzerspjrlsz'
        addresses = [
            base,
            pointer,
            enterprise,
            testnet_base,
            testnet_pointer,
            testnet_enterprise,
        ]
        bad = enterprise[:-1] + b'q'
        data = b'pay to ' + b' or '.join(addresses) + b' but not ' + bad + b' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {address: 'ADA' for address in addresses})

    def test_extract_polkadot_addresses_of_both_lengths(self):
        short = B'1bBbz78AeV1nheSvd3RssaTopgdUTUibPhCFWqGBXt5fcdd'
        long = B'14WUwoFcqZ6eyqKkB4Q5mEJvootrfhiGPYoooKAJxNztDWZ8'
        data = B'pay to ' + short + B' or ' + long + B' now'
        labels = {bytes(chunk): chunk.meta['type'] for chunk in data | self.load()}
        self.assertEqual(labels, {short: 'DOT', long: 'DOT'})
