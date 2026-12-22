import base64
import hashlib
import json
import lzma

from Cryptodome.PublicKey import RSA
from Cryptodome.Util.asn1 import DerObject, DerSequence

from refinery.lib.asn1.cms import parse_content_info
from refinery.lib.asn1.tree import Node, parse

from .. import TestUnitBase

_CERTIFICATES = [1, 0, 3]
_SIGNER = [1, 0, 4, 0]


def _chain(data: bytes, path: list[int]) -> list[Node]:
    node = parse(memoryview(data))
    assert node is not None
    chain = [node]
    for index in path:
        assert node.children is not None
        node = node.children[index]
        chain.append(node)
    return chain


def _with_length(data: bytes, node: Node, size: int) -> bytes:
    head = data[node.start:node.body]
    count = head[1] & 0x7F if head[1] & 0x80 else 0
    if count:
        encoded = head[:2] + size.to_bytes(count, 'big')
    else:
        assert size < 0x80
        encoded = head[:1] + bytes((size,))
    return data[:node.start] + encoded + data[node.body:]


def _spliced(data: bytes, path: list[int], start: int, stop: int, insert: bytes) -> bytes:
    chain = _chain(data, path)
    delta = len(insert) - (stop - start)
    data = data[:start] + insert + data[stop:]
    for node in reversed(chain):
        data = _with_length(data, node, node.size + delta)
    return data


def _der_elements(data: bytes) -> list:
    sequence = DerSequence().decode(data)
    return [sequence[index] for index in range(len(sequence))]


def _der_certificates(data: bytes) -> list[bytes]:
    content = DerObject().decode(_der_elements(data)[1]).payload
    for element in _der_elements(content):
        if isinstance(element, bytes) and element[0] == 0xA0:
            certificates = DerObject().decode(element).payload
            size = len(certificates)
            length = bytes((size,)) if size < 0x80 else bytes((0x82,)) + size.to_bytes(2, 'big')
            return _der_elements(B'\x30' + length + certificates)
    raise LookupError


class TestPKCS7(TestUnitBase):

    FINGERPRINTS = [
        'e1d782a8e191beef6bca1691b5aab494a6249bf3',
        '3ba63a6e4841355772debef9cdcf4d5af353a297',
        'b58e990ff7401dc84eed050b2b6e351c37dad74a',
        '60ee3fc53d4bdfd1697ae5beae1cab1c0f3ad4e3',
    ]

    def _signature(self) -> bytes:
        data = bytes(self.SIGNATURE1)
        root = parse(memoryview(data))
        assert root is not None
        return data[:root.end]

    def _parse(self, data: bytes) -> dict:
        return json.loads(bytes(self.load()(data)))

    def _fingerprints(self, data: bytes) -> list[str | None]:
        return [certificate.get('fingerprint') for certificate in self._parse(data)['content']['certificates']]

    def _attribute(self, attributes: list[dict], name: str):
        value, = (attribute['value'] for attribute in attributes if attribute['type'] == name)
        return value

    def test_parsing_of_nested_signature(self):
        unit = self.load()
        result = unit(self.SIGNATURE1)
        result = json.loads(result)
        self.assertEqual(result['content']['signerInfos'][0]['unsignedAttrs'][1]['type'], 'microsoftNestedSignature')
        self.assertTrue(all(isinstance(item, dict) for item in result['content']['certificates']),
            'failed parsing at least one certificate')

    def test_certificate_fingerprints(self):
        result = json.loads(self.load()(self.SIGNATURE1))
        fingerprints = [cert['fingerprint'] for cert in result['content']['certificates']]
        self.assertEqual(fingerprints, [
            'e1d782a8e191beef6bca1691b5aab494a6249bf3',
            '3ba63a6e4841355772debef9cdcf4d5af353a297',
            'b58e990ff7401dc84eed050b2b6e351c37dad74a',
            '60ee3fc53d4bdfd1697ae5beae1cab1c0f3ad4e3',
        ])

    def test_certificates_inside_a_nested_signature_have_fingerprints(self):
        signer = self._parse(self.SIGNATURE1)['content']['signerInfos'][0]
        nested = self._attribute(signer['unsignedAttrs'], 'microsoftNestedSignature')
        self.assertEqual(nested['contentType'], 'signedData')
        der = self._signature()
        node = _chain(der, [*_SIGNER, 6, 1, 1, 0])[-1]
        expected = [hashlib.sha1(certificate).hexdigest() for certificate in _der_certificates(der[node.start:node.end])]
        self.assertEqual(expected, self.FINGERPRINTS[2:])
        self.assertEqual([certificate['fingerprint'] for certificate in nested['content']['certificates']], expected)

    def test_a_certificate_with_a_value_that_does_not_decode_keeps_its_fingerprint(self):
        damaged = bytearray(self._signature())
        damaged[damaged.index(b'DigiCert Inc')] = 0xE9
        expected = [hashlib.sha1(certificate).hexdigest() for certificate in _der_certificates(bytes(damaged))]
        self.assertNotEqual(expected, self.FINGERPRINTS)
        self.assertEqual(self._fingerprints(bytes(damaged)), expected)

    def test_certificate_name_and_time_transforms(self):
        result = json.loads(self.load()(self.SIGNATURE1))
        tbs = result['content']['certificates'][0]['tbsCertificate']
        self.assertEqual(tbs['subject']['commonName'], 'DigiCert Timestamp 2021')
        self.assertEqual(tbs['validity']['notBefore'], '2021-01-01 00:00:00+00:00')

    def test_unsign_negative_serial_recovers_unsigned_byte_value(self):
        from refinery.lib.asn1.cms import _unsign
        self.assertEqual(_unsign(-1), 255)
        self.assertEqual(_unsign(-128), 128)
        self.assertEqual(_unsign(-32768), 32768)

    def test_unsign_large_negative_serial_does_not_overflow(self):
        from refinery.lib.asn1.cms import _unsign
        serial = int.from_bytes(b'\x80' + bytes(15), 'big', signed=True)
        self.assertEqual(_unsign(serial), '80000000000000000000000000000000')

    def test_unparsable_content_info_raises_runtime_error(self):
        from refinery.lib.asn1.cms import parse_content_info
        with self.assertRaises(RuntimeError):
            parse_content_info(bytes.fromhex('807f41'))

    def test_a_digest_that_reads_as_der_is_shown_as_its_bytes(self):
        data = bytes(self.SIGNATURE1)
        marker = bytes.fromhex('06092a864886f70d0109043116 0414'.replace(' ', ''))
        offset = data.index(marker) + len(marker)
        data = data[:offset] + bytes.fromhex('0412') + data[offset + 2:]
        signer = self._parse(data)['content']['signerInfos'][0]
        self.assertEqual(self._attribute(signer['signedAttrs'], 'messageDigest'), data[offset:offset + 20].hex().upper())

    def test_extension_values_are_decoded_by_the_type_that_x509_gives_them(self):
        tbs = self._parse(self.SIGNATURE1)['content']['certificates'][1]['tbsCertificate']
        extensions = {extension['extnID']: extension['extnValue'] for extension in tbs['extensions']}
        self.assertEqual(extensions['basicConstraints'], [True, 0])
        self.assertEqual(extensions['keyUsage'], '1000011')
        self.assertEqual(extensions['extKeyUsage'], ['timeStamping'])

    def test_an_rsa_public_key_is_decoded_by_its_algorithm(self):
        key = RSA.import_key(_der_certificates(self._signature())[1])
        tbs = self._parse(self.SIGNATURE1)['content']['certificates'][1]['tbsCertificate']
        self.assertEqual(tbs['subjectPublicKeyInfo']['subjectPublicKey'], [F'{key.n:X}', key.e])

    def test_a_counter_signature_has_the_fields_of_a_signer(self):
        signer = self._parse(self.SIGNATURE1)['content']['signerInfos'][0]
        counter = self._attribute(signer['unsignedAttrs'], 'counterSignature')
        self.assertEqual(list(counter), [
            'version',
            'sid',
            'digestAlgorithm',
            'signedAttrs',
            'signatureAlgorithm',
            'signature',
        ])
        self.assertEqual(counter['sid']['issuer']['commonName'], 'DigiCert SHA2 Assured ID Timestamping CA')
        self.assertEqual(self._attribute(counter['signedAttrs'], 'signingTime'), '2021-01-28 16:57:36+00:00')

    def test_a_timestamp_token_in_ber_decodes_its_tstinfo(self):
        result = self._parse(self.TIMESTAMP_TOKEN_BER)
        content = result['content']['encapContentInfo']
        self.assertEqual(content['eContentType'], 'tstInfo')
        info = content['eContent']
        self.assertEqual(info['version'], 1)
        self.assertEqual(info['policy'], '1.2.3.4.1')
        self.assertEqual(info['messageImprint']['hashAlgorithm']['algorithm'], 'sha256')
        self.assertEqual(info['messageImprint']['hashedMessage'], '0410DBD70FF3D460519E8DA44702CD5C24300ECB08D44F1F34DC9216F97BE81F')
        self.assertEqual(info['serialNumber'], 2)
        self.assertEqual(info['genTime'], '2026-12-22 11:48:38+00:00')
        self.assertEqual(info['accuracy'], {'seconds': 1})
        self.assertEqual(info['nonce'], 0x03BEAC65AF99C45F)
        self.assertEqual(
            [certificate['fingerprint'] for certificate in result['content']['certificates']],
            ['97c495fae6df2a530f1c1296f664449294ab5ce2'],
        )

    def test_fields_after_a_missing_validity_are_kept(self):
        data = self._signature()
        validity = _chain(data, [*_CERTIFICATES, 1, 0, 4])[-1]
        data = _spliced(data, [*_CERTIFICATES, 1, 0], validity.start, validity.end, B'')
        result = self._parse(data)
        tbs = result['content']['certificates'][1]['tbsCertificate']
        self.assertNotIn('validity', tbs)
        self.assertEqual(tbs['subject']['commonName'], 'DigiCert SHA2 Assured ID Timestamping CA')
        self.assertIn('subjectPublicKeyInfo', tbs)
        self.assertIn('extensions', tbs)
        self.assertEqual(self._fingerprints(data), [hashlib.sha1(certificate).hexdigest() for certificate in _der_certificates(data)])
        self.assertIn('sid', result['content']['signerInfos'][0])

    def test_fields_after_an_appended_element_are_kept(self):
        data = self._signature()
        tbs = _chain(data, [*_CERTIFICATES, 0, 0])[-1]
        data = _spliced(data, [*_CERTIFICATES, 0, 0], tbs.stop, tbs.stop, bytes.fromhex('020105'))
        certificate = self._parse(data)['content']['certificates'][0]
        self.assertEqual(certificate['tbsCertificate']['...'], [5])
        self.assertEqual(certificate['tbsCertificate']['subject']['commonName'], 'DigiCert Timestamp 2021')
        self.assertEqual(certificate['signatureAlgorithm']['algorithm'], 'sha256WithRSAEncryption')
        self.assertIn('signatureValue', certificate)
        self.assertEqual(self._fingerprints(data), [hashlib.sha1(certificate).hexdigest() for certificate in _der_certificates(data)])

    def test_a_certificate_length_one_byte_off_costs_no_other_certificate(self):
        data = self._signature()
        certificate = _chain(data, [*_CERTIFICATES, 0])[-1]
        for delta in (+1, -1):
            with self.subTest(delta=delta):
                damaged = _with_length(data, certificate, certificate.size + delta)
                self.assertEqual(self._fingerprints(damaged), [None, *self.FINGERPRINTS[1:]])

    def test_a_certificate_list_one_byte_short_keeps_every_certificate_and_the_signer(self):
        data = self._signature()
        certificates = _chain(data, _CERTIFICATES)[-1]
        damaged = _with_length(data, certificates, certificates.size - 1)
        self.assertEqual(self._fingerprints(damaged), self.FINGERPRINTS)
        signer = self._parse(damaged)['content']['signerInfos'][0]
        self.assertEqual(signer['sid'], self._parse(data)['content']['signerInfos'][0]['sid'])

    def test_damaged_copies_of_a_signature_decode_without_error(self):
        data = self._signature()
        copies = [data[:cut] for cut in range(1, len(data), 37)]
        for offset in range(1, len(data), len(data) // 16):
            for byte in (0x00, 0xFF, 0x80):
                damaged = bytearray(data)
                damaged[offset] = byte
                copies.append(bytes(damaged))
        for copy in copies:
            self.assertIsInstance(parse_content_info(copy), dict)

    def test_an_element_after_the_values_of_a_signed_attribute_is_kept_under_three_dots(self):
        data = self._signature()
        path = [*_SIGNER, 3, 0]
        attribute = _chain(data, path)[-1]
        data = _spliced(data, path, attribute.stop, attribute.stop, bytes.fromhex('020105'))
        signer = self._parse(data)['content']['signerInfos'][0]
        self.assertEqual(signer['signedAttrs'][0], {'type': 'spcSpOpusInfo', 'value': {}, '...': [5]})

    def test_an_element_after_the_value_of_a_name_attribute_is_kept_under_three_dots(self):
        data = self._signature()
        issuer = self._parse(data)['content']['certificates'][0]['tbsCertificate']['issuer']
        path = [*_CERTIFICATES, 0, 0, 3, 0, 0]
        attribute = _chain(data, path)[-1]
        data = _spliced(data, path, attribute.stop, attribute.stop, bytes.fromhex('020105'))
        self.assertEqual(self._parse(data)['content']['certificates'][0]['tbsCertificate']['issuer'], {**issuer, '...': [5]})

    def test_a_name_attribute_of_a_malformed_type_is_kept_under_three_dots(self):
        data = self._signature()
        issuer = self._parse(data)['content']['certificates'][0]['tbsCertificate']['issuer']
        oid = _chain(data, [*_CERTIFICATES, 0, 0, 3, 0, 0, 0])[-1]
        damaged = bytearray(data)
        damaged[oid.stop - 1] |= 0x80
        expected = {key: entry for key, entry in issuer.items() if key != 'countryName'}
        expected['...'] = [{'type': '550486', 'value': 'US'}]
        self.assertEqual(self._parse(bytes(damaged))['content']['certificates'][0]['tbsCertificate']['issuer'], expected)

    def test_a_tstinfo_damaged_inside_still_shows_its_fields(self):
        token = bytes(self.TIMESTAMP_TOKEN_BER)
        intact = self._parse(token)['content']['encapContentInfo']['eContent']
        damaged = token.replace(bytes.fromhex('020803beac65af99c45f'), bytes.fromhex('020903beac65af99c45f'))
        info = self._parse(damaged)['content']['encapContentInfo']['eContent']
        self.assertEqual(info, {**intact, 'nonce': '03BEAC65AF99C45F'})

    SIGNATURE1 = lzma.decompress(base64.b85decode(
        B'{Wp48S^xk9=GL@E0stWa8~^|S5YJf5;5WAvF<k%{AcE^E=O>Sa;=U-fb<qk}DiB}`2VL~3W}sd*dR+R0{)~K^oc2*Lvmqciwus=;'
        B'sm$4Y-e_2Ow%TCECA2H@kVb$F_fq>39qg?kh@!XeN!LYVz`|`5m4QH}oamB5Ty=B+G;#9wtuyzEk=wq~jdMXm;q9B>@72FHwsMEA'
        B'6WT*VZ)RCyWNIjC7B1Xf=G;Xxb0hM|JEp7F0+xL6(X4Me(VX-5CVYl@#-ikv5oG0Ndw;U;J5b>21;ot(t*}Y<df7Q0`Hf=8yL}`O'
        B'a7QgCcQTOIwqON#FnM6%8!`nol}$3DTQHQMoO33HgT>INy~OX?F{L#BAzp*}i@DsIgXu;kbQSb#4vZy@Sxr@Z**A>-zZa}Dsz-qP'
        B'(d|tVlJm^skVX_-5GwQ-fKKInSMeIz2i<SrvAi;!yLzrLb7#$UvB8W(6m2~ielYng-7lB;EYOR{(QW`a%wW1STsU1K^l`{uEg(O@'
        B'2JN5y2z<QM9EP*hNe5pJhuL$ReLXOI0>&RcABry364IzX6;9V}x>r%{?QLokOSO{80H<Oj6waw!Yx?9uJ5{?3o}x!$oCFczjnTMF'
        B'*jo$KpC70pZ|Vdjej-CY-36hLP2NT`yTP0-j<ni#Fa?r?^H96?N&pJiB4({q0y<<&6){8R@eE<#CWvjzsLvsmc$xEzFZXM7;dLC4'
        B'%*QT53%+rnSu%9=yNAW~ScJ9#_8kcgxyLXYq$xftN%=^o>&q%Vx5EbbiB5#Xr2TeaN6ywgA&hG~l43aKVdM{1=)=zq`KEK7Nr}8V'
        B'(=-oW&axZlBR_$-pGh3YmQx7-|HO*tb1++f4pvU)RTa5Bb>dFR2PbWe2B?D^-imfDp9vADW&2_O34MflZG)j&Vt^kozuJ<K`A6Hh'
        B'p-h$b^vFe%zf}~cTd{<TSLGEN)j)%9#@{E87V2io$KM%EH&C<+Up<{@g03_$HcG<r^El&2*C!XUd(SD=U+m58ihj|r#IPM?ig+Yi'
        B'>7FGW%5w>f<?|z*3gS(^EyfqUx^0(eN&2U%A&!F-m!i0<LuW|bx~?n9t<zuF9U?OuEQ<xzA2*<@Thh^JE7<SLPvEEP$7qzZ8S8Xd'
        B'eghai?4EuR{G>nYWSBn=toLe#i47&w4r_cs9<b`H%034{p&iI%3_gfC0t-Q)%d#ZwZ^-)0ag5Fs{%vS_BseGi)rJtvf2mbKb>LHz'
        B'D6w|{$mDxh?1!oBFKl}hm1Y%Et~UZ<1=}E-%S7dGT&4%wjb!)Px1F}LcxNh}L$+&7Ps>-8sMNBC*DdnjjuXaOl~nNHffij!7t@S('
        B';|s>$|6L!Q@G^$GknBCxXB5o#vlE(V#R;uL0cu3AOF7cmQle8&N(C*?U51mI%8#i3&h3a7SKSF=m<;v;P3|{#TnWc^;cw<<A^YP@'
        B's)c9AS44;i4?n_@2r%L5&`GjM=VJy?A6;Jbz(<|ZtU))i5;{D15(l6PCgQTt`5y_lc)mS(uQXqdK8dRKc*YBg(!GS@QC5F=e@N+-'
        B'O(VU92_f{C^U)eXC!pU%<oBJ*?`jA}NgC$u^f~?o&quhr#EhpCk;R)mDOe4>HZQ6$F|_JXdR_DjpaGGzb>kN3h#!MgAxL+uU*KeT'
        B'a^<P}Z)GohCbso|!aw+)EDWjphcsHt`P1d-<byYZ^LTYZ5f<K}LwGj&5zZ#N465cb`f;W>Y2E4QwNc%x3{W_-<d6vuqwB!hC5hdm'
        B'5Mdenj3qU-Kfok!RplmD(SS2o19=2W0Yi^Gl)g{;7uw1pGFyzS{?C8zV&g>tA{uXE@!qE!d*tTHp^h0As_16gW@KL0oA&_hS|X+d'
        B'GG}TK{({4xnYVhEfJ_DF4BAlQbA8N}e5E*|W-Ey+(TOp3SJ|E0V9ePD@Xwiu%5$z3oMD*^Ht6K4^H0M{Aj@3FwNsEcMS;sgf1o3m'
        B'YTU$NgD4*$RDe&?>=Q>5Md;Xi<TY4tpA21qDq*#>;r$W4|1CJt33F5_h5>`Ca##|JfH{8`fKdG~5q*V_=;DBy9A6yP)s>|ij$p0('
        B'tMP!1%%%Nn7#!|}0-ZNPf!3}8P&Stahf7hd0%zPl+eF4!t0Zw$(o1o&BE9(wBb(P78~bwLeIL)t*VeZy;o^jZpjp$hoGyqedKnii'
        B'z%r#biLtRUH3Q+nnSQ>&LnGRAg*q`>7FIga#S~QcQRRm74I3~{Y9<>tySgG_AAItyeZt^$_F?87=PV~wT+)7LOizWk3Kf59+l+d!'
        B'k}5js(HS%p`cDwxx%f41EYocu$QA5jNfOrx?oOux)|G-x{)I=}$THY?y|1csMU8TQJfkeXo_Bt4E*~O--a|_{-wm7Vr+HPXgBDT='
        B'?#@p=fT%e5_u|ka-Q2J-N>!nxtKBnni|2@&i!UULfO?5Qf8-Oo(nUq|S}u99WB(7ibXdNI0-dL!*Bc`H`{`a#PUwjYq`iAU<uR;J'
        B'_^$EJq!x9VUbbLw7ALnI>@6tY+qx53McMr)>L0H78=wpUrd4Er8tYD^&Fmdi_aLuA_~{R;=}HBlaXMyupKMnXmUQC5`3sa*`|yRP'
        B';6<F!|C3+#8-F0SWo<XmH8TotHN;;Kz=a1AplM$H;oJ+d(|fVauOU~Y;}Vjt;$QZWc%To)$KLOi*`>Z%^G;z7UvMuSP_6$NsAodz'
        B'O^#I@$?v8~sh4(BO~TvD--lxASzQf!P3W&}U^gm}n1}$Y`)>akApHJuXB_MRuhS5XovTsXb5i5yd7p-G*Q`t0QB?OX)dIWjLs>Ej'
        B'#4+91_ZR5H=w!8qgU5~u&bf6Av5Qg+)#<%%I8Hw?*`TT>)E#Fk3`Ty(;NZ!BSiy?v9Ztph8qgUGpUT>gH66eubQH<K@Pee)37=49'
        B'f>fz?SoZ(Z#39gDt4%19NV?iFg1Rl?qvIkcj7tYi!{Gc9D&;A8&*TyQ7Sz^4fc5}c&k^sTMG?(&MBvN0<7_37)@0Y}s?LCFUc`h-'
        B'>HelwcqYY8&0le*cabTZUq}W$bL$o3leZ9Kf37Hoq=3~*Xigrz&nRAu54KY!N`n2h`L-Qiv7UH^0ML^6qG2<RQ+^n^Uz@M$bgU#_'
        B'W+5tuFnwkw{!)&Q`@`k|os7v{v&&I2-K8WBghjB4^Tz$Io3;g?e(d3If#@(|KPyz_HH!EU-yhQ1+VVjPPY5wRPVOw>-S$#2^8Fwr'
        B'o;)}M{%_*AgJ60Wx!!t|x+_RcFX}iD0zKh9Zs`J(d`VTWc08YRs+Q(u?_aD@@x;%I0q{Kd{8^8UlQ7q=9q>DM`%lVIGP-ppAvZ&U'
        B'E4#&ax^F+*!1Ih5#yXwepC>Vz8tqe$@M^r6r>(8YQ*Uj&<w+7me}N=#eZ{)&MNV>iXP3f%=jZ>qm`H3DkARQ2-~t7siuEG%Pf`u4'
        B'kG&Y}x9l3k|6LO-0OPM{f*c4qCb!XF#&b($0<kiK<MS^``nHm6%(ZVu$T>5iWWLA{$&S8Y3h+1FUR7JbjZLVoW!&dm)GcK7z-WCt'
        B';suY|Yi3Oi;bZZ<r*5xvcd_!Wdd&z3u)enpVS|#ut~jyaaV!j-58<C8Zn#w!L^*YFx}Xk!(waL;x^be=v-C=(`~%b$YrSQ~a`pKo'
        B'5^gX1!k<WFm!Pkc4%17jaE~Gd9`={<*zg<q{_Tz(<H9T6ci?e6J|t9BH)meiOu6atQ-NoCUYc@Ru~}N=rt!*Zi^E)$Nm_Yr1HL;T'
        B'3)dfDapI+6<&lI1Q!t*swe>c4<q6K%Bz|oa!i{ivCNtXf?yUL4vJr|01x6Yc(o<1RMN&*<y(9wo&t$#Nxn`|7tl>hAk;GVhZaX{g'
        B'd`-lreljN?i&`Fha*sgsq#haPOz?~>Q)bhG{h?lIh5`7@Q*6lKOxp5tiv>xps&yq2h=Em}4udH-J?)%H6N0?U-s(e3WAk+bU8QKh'
        B'b8UbakU4}?*`E4_`4qU(y#Y3Jji-ue<w=AO0B1Y2gZyPTPXnB|EcUP&<57hVGIO;8PE12tC91fIWWzv;VaFB-)DFXGwzUy;iuxOn'
        B'idDik8}Q5w381BmEU~7F?X6`KQ?>0HrO70D5M-2;VdZXzWxJoZ@X<N0C_k4a9qc>&oOPyXR*5tP(<K!|I?@<d$&u2~aT)0ipa210'
        B'3QWWF@{kebp5XN_hs4b6^wYwZx2IWf{cNZPuWcW(zvy8t#Sv85z<$0<s-QW7ib&PA%h;^CqLp`k9kgCMb_TBeo#M>HB4ks_kfo_g'
        B'O(DnBR0;8{<JN91cMNZ(Rr(kY*yT1wfAfJ7!feqY*gZftUG5x$`kYB9Cd|dafkge=RE~ekI}j{9kIQACD#T9pfmbZl6Em3>h%bfd'
        B'Xp#*V#qo5^g$8mpwXaO~+{8_b?u)sMNw*<l8`}gW<H!uhR|(l<Hy)uhql?JDMKWvRA??OFmE8nI>y0jvuqh*g1h89#i~Nik))^~2'
        B'l*I6NR12emsg{ASIZ(MW6u+gFU&9t6EYCH!atIZqDmM?ici36XXY_`o--w(EmYfHj_<OR?6l=ymUd5^U${oG*V4x_~CWWq=%=L10'
        B'BoX+#S<-uv(JH4>SI+`HzHi3DibXOl34k{hrBf<E+DfY#7tI*(4Lpgm4EXL_7n3<;Z8SuV>zfFenguROp}<|I;!#IV4ne`D&Z9M)'
        B'KsY5k_ixq2uoS4Juy9hKI+Bw|c;%=tNqZ_%pb2ghybu$y4=;hYajD(2>pvi0ZsImW*|1Hjhn(Jx@NBjBbZMC5d(v4JM5(aJ;>`L~'
        B'PWv7Lh<iFnkT-{RGDP~Z*0NviM*Zb?G%Nnv@hin39>a5fPJO3S1ckCdW`?w-mne)cb|ssDcw4&2fYo(ZO=TFp)D29PC9|X9oXmla'
        B'dRPRlWQ2<3)OufYFKepi{XCWYS$YN3tJ3GJXUGu4!jQl{F~!N(#CMvF@XtNItb8iAbbzA-%2MR7JTMlA8|y^+mgE7Xp3@lprQz#b'
        B'3$)YSK4GQOwuGhcIo_ZDI*QQ7;>+iWHhc(4#+l>MyPCl1Dj@ABI0txu%0>3pmX%4IF%vLzhVYP0V6Xk(kGb#%-i)!jTZqO`8vH0j'
        B'V%!K|j8%lX9(oU9PH0-`6eR)!yvv$wUy#LjuNcR#HB~+G*dKD_8dhk`1qfzlF^E16--0?y&-{xp@yJX2$<t1aawxZSDqqC9gXZ1u'
        B'42jIWr~KyHm@B9in(8=m{AwjY{k8T<BAvO&2&kZ5h(`<^qB-#C<<vdWPWpaS^fWD^J9xg{fe;z=dd;LPu5m{W1{zf?Do=Eo$TZ|x'
        B'+}P2I=WpF65oZ(kRgau7>bM;p4!bB^><MOtrGV&BP-cPz!SsG+`^lw4<J@*TqghA}=ab$^&_A`qm?N1s5N0m?i-feLv7NgffVJx3'
        B'@GW3i=dgrl*leb&;!&nz{iddgOCOA+gW>NOGwsYWj?|f7rG>n|Bsv<G4xFGvB9Z=8Fj0jzJY!Q}gFQYZP-g^Swe`_Tq-wk5l-TPq'
        B'a@s0*3=&aha~uawy5*tKTp3gtpEA>C<Dq;RJICcFJQCodRh3%aw<h3^0c*|Q5c8!X{M-Bmd$8jdX?0U?KdHGHO*?NelENP#%1l%#'
        B'Ar=r6*IKdtJ)m&eVwz1o*{wa?3`tWplj#%C_e<QOYrfuS$zRb%XTi~TrKyf0;x$k&;=V?{H)^H9qC{CpY<*O}PhTLB%Df)xdfZKT'
        B'+1b|byQ615zshFVSwOt%_pIkE4=a{u6m)4igSo0Tj-AGw=dt$C#`f4$A-Xwys&@G6+VBs;!W@#B#IYF>!V$??oVkKi0&6gpp0T<P'
        B'N7!BEk+l&}sJStMVC;eolojDtvkOe#+JbW(qc=1Imy%Fk!N_=_JRv45LB4usCHMW1ErxK3S=GtQ;9Ug!>6iKttc}OzH;N1ubKkFO'
        B'ScrV$Kdv)hQ7Ce3Q}OhCSNs*Qf9e{s)}tcyE{{^9VEUi4zllq!BXY}&LrrO?zd=>hfSF??qWF3JS-vXOl=)>QIsoi@WbdIKH0A!<'
        B'q+Or#dk{Ll&Y~`cM{d+KozO`t@tT7iZr2IC4v4-p*8t`b`26$$?<+r2hv-iR+)=UahY=Yg`npgY19&F@TC;qcO01jr0|{=Tk1%-I'
        B'JCLE?Y{(^|B-t3YxROQhYZSw911@9tcZ|l6QQ`!Rtz8Rp?`D=T(gF<NI|T)3w@`#qy0f-2R@j)}a@EJEo3|zPz&UAsc-brPDHsge'
        B'-8m?L6;?Z13y1<3Hl=;yCZng5&}ZJcVIJ{K?D1f!*x@C~Na8ch<EBn=<P__eWRFrb)uECz$|}SPZjonm3>8W^6`M@2uwgF8`<F7('
        B'i28`+R7p^q!lKhKH@O~YT2$+CWkGBX)K#su<sq2I9~y~$8G5uJw28{l(3t|xe_r+1oQ*m9#|i_Lo*#=zk}h|b0BwjY`Qul{6@4Kh'
        B'Cj+PBKc{ump9&}jkR_4*hSO@>l&FdF8AVxcNW@r~oc{}pZ+Q>E@x8P$tbBLv6KCyi;b&po)9BX%alTVIa0Jw)VTt1>4JpqHeVr6O'
        B'-H=j@xcc=<1QbF8Xg(3zh(Md_6_l7?F&U*Jn329`iTW~ybc(qpZUiz1VK`+o->06c4V2#AgV3odhuUh1{)t>jOS`n9flf>bEg4Bk'
        B'Yg7e+4vF~12>a2`^uyV{A|ysSlvE8{ypA3s!CM}ee{jnFi<toi+R9h>X4KjTHAXy@CF5m$z`pt3z?unaP0iyQkNkWuy9HQURbp@e'
        B'00000X{(o|3!|$d00GS?xNiUe8du*0vBYQl0ssI200dcD'
    ))

    TIMESTAMP_TOKEN_BER = base64.b64decode(
        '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'
    )
