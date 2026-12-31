import inspect
from .. import TestUnitBase


def bytestring(c):
    if _d := inspect.getdoc(c):
        return _d.encode('ascii')
    raise ValueError


@bytestring
class XML_TEST_FILE:
    """
    <?xml version="1.0"?>
    <WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
        <name>34C3</name>
        <SSIDConfig>
            <SSID>
                <hex>33344333</hex>
                <name>34C3</name>
            </SSID>
            <nonBroadcast>false</nonBroadcast>
        </SSIDConfig>
        <connectionType>ESS</connectionType>
        <connectionMode>auto</connectionMode>
        <autoSwitch>false</autoSwitch>
    </WLANProfile>
    """


class TestXMLUnpacker(TestUnitBase):

    def test_xml_unpacker_01(self):
        unit = self.load('WLANProfile/SSIDConfig')
        test = str(XML_TEST_FILE | unit)
        self.assertIn('33344333', test)

    def test_id(self):
        from refinery.lib.id import get_text_format, is_likely_xml, Fmt
        self.assertEqual(get_text_format(XML_TEST_FILE), Fmt.XML)
        self.assertTrue(is_likely_xml(XML_TEST_FILE))

    def test_attribute_named_like_a_derived_property_is_prefixed(self):
        """
        Attribute names come from the input document, so a document can contain an attribute that is
        named like a property refinery derives from a chunk. Such a name has to be prefixed rather
        than shadow the derived property.
        """
        data = B'<root ext="edit" spidmax="1035"/>'
        result, = data | self.load() | []
        self.assertEqual(str(result['_ext']), 'edit')
        self.assertEqual(str(result['_spidmax']), '1035')

    def test_prefixed_attribute_does_not_hide_the_derived_property(self):
        data = B'<root size="99"/>'
        result, = data | self.load() | []
        self.assertEqual(str(result['_size']), '99')
        self.assertEqual(int(result['size']), len(result))

    def test_lure_document(self):
        data = self.download_sample('e6daa00e095948acfc176d71c5bf667a0403e5259653ea5ac8950aee13180ae0')
        data = data | self.ldu('xt', 'settings.xml') | bytes

        pipe = self.load_pipeline('xtxml w.settings/w.rsids/w.rsidRoot [| eat val ]')
        self.assertEqual(data | pipe | str, '00BA5B2D')

        pipe = self.load_pipeline('xtxml docVars/10* [| eat val ]| hex | wshenc | carve -dn5 string [| dedup | pop k | swap k | hex | xor var:k ]| xtp url')
        self.assertEqual(data | pipe | str, 'http'':/''/trust-certificate''.net')

    def test_element_followed_by_text_is_extracted_without_that_text(self):
        self.assertEqual(
            B'<a><b><c>1</c></b>tail</a>' | self.load('a/b') | bytes,
            B'<a><b><c>1</c></b></a>' | self.load('a/b') | bytes,
        )
