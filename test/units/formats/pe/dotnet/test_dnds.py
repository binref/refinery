import json
import base64
import lzma
import zlib

from ..... import backlog
from .... import TestUnitBase


LIST_OF_FIVE_STRINGS = bytes.fromhex(
    '0001000000FFFFFFFF010000000000000004010000007F53797374656D2E436F6C6C65637469'
    '6F6E732E47656E657269632E4C69737460315B5B53797374656D2E537472696E672C206D7363'
    '6F726C69622C2056657273696F6E3D342E302E302E302C2043756C747572653D6E6575747261'
    '6C2C205075626C69634B6579546F6B656E3D623737613563353631393334653038395D5D0300'
    '0000065F6974656D73055F73697A65085F76657273696F6E0600000808090200000005000000'
    '0500000011020000000800000006030000000161060400000001620605000000016306060000'
    '000164060700000001650D030B'
)

OBJECT_ARRAY_OF_SIX = bytes.fromhex(
    '0001000000FFFFFFFF010000000000000010010000000600000006020000000566697273740D'
    '050B'
)

OBJECT_ARRAY_OF_THREE_HUNDRED = bytes.fromhex(
    '0001000000FFFFFFFF010000000000000010010000002C01000006020000000566697273740E'
    '2B0100000B'
)

INT_ARRAY_OF_TWO_BY_THREE = bytes.fromhex(
    '0001000000FFFFFFFF0100000000000000070100000002020000000200000003000000000801'
    '00000002000000030000000400000005000000060000000B'
)

JAGGED_INT_ARRAY = bytes.fromhex(
    '0001000000FFFFFFFF0100000000000000070100000001010000000200000007080902000000'
    '09030000000F02000000020000000801000000020000000F0300000003000000080300000004'
    '000000050000000B'
)

STREAM_HEADER = {
    'Type': 'SerializedStreamHeader',
    'Data': {
        'RootId': 1,
        'HeadId': 0xFFFFFFFF,
        'MajorVersion': 1,
        'MinorVersion': 0,
    },
}

LIST_OF_FIVE_STRINGS_CLASS = {
    'Type': 'SystemClassWithMembersAndTypes',
    'Data': {
        'ClassInfo': {
            'ClassName': (
                'System.Collections.Generic.List`1[[System.String, mscorlib, Version=4.0.0.0, '
                'Culture=neutral, PublicKeyToken=b77a5c561934e089]]'
            ),
            'Members': ['_items', '_size', '_version'],
        },
        'MemberTypeInfo': {
            'TypeCodes': ['StringArray', 'Primitive', 'Primitive'],
            'TypeInfos': [None, 'Int32', 'Int32'],
        },
        'Members': {
            '_items': ['a', 'b', 'c', 'd', 'e', None, None, None],
            '_size': 5,
            '_version': 5,
        },
    },
}

JAGGED_INT_ARRAY_OUTER = {
    'Type': 'BinaryArray',
    'Data': {
        'BinaryArrayTypeEnum': 'Jagged',
        'Rank': 1,
        'Lengths': [2],
        'LowerBounds': [],
        'TypeEnum': 'PrimitiveArray',
        'AdditionalTypeInfo': 'Int32',
        'Value': [[1, 2], [3, 4, 5]],
    },
}

LIST_WITH_A_REPEATED_STRING = bytes.fromhex(
    '0001000000FFFFFFFF010000000000000004010000007F53797374656D2E436F6C6C65637469'
    '6F6E732E47656E657269632E4C69737460315B5B53797374656D2E537472696E672C206D7363'
    '6F726C69622C2056657273696F6E3D342E302E302E302C2043756C747572653D6E6575747261'
    '6C2C205075626C69634B6579546F6B656E3D623737613563353631393334653038395D5D0300'
    '0000065F6974656D73055F73697A65085F76657273696F6E0600000808090200000003000000'
    '03000000110200000004000000060300000005616C7068610604000000046265746109030000'
    '000A0B'
)

LISTS_SHARING_AN_INT_ARRAY = bytes.fromhex(
    '0001000000FFFFFFFF010000000000000004010000001C53797374656D2E436F6C6C65637469'
    '6F6E732E41727261794C69737403000000065F6974656D73055F73697A65085F76657273696F'
    '6E05000008080902000000020000000200000010020000000400000009030000000904000000'
    '0D020F0300000003000000080100000002000000030000000104000000010000000905000000'
    '010000000100000010050000000400000009030000000D030B'
)

PAIR_WITH_A_NULL_VALUE = bytes.fromhex(
    '0001000000FFFFFFFF01000000000000000401000000E40153797374656D2E436F6C6C656374'
    '696F6E732E47656E657269632E4B657956616C75655061697260325B5B53797374656D2E5374'
    '72696E672C206D73636F726C69622C2056657273696F6E3D342E302E302E302C2043756C7475'
    '72653D6E65757472616C2C205075626C69634B6579546F6B656E3D6237376135633536313933'
    '34653038395D2C5B53797374656D2E537472696E672C206D73636F726C69622C205665727369'
    '6F6E3D342E302E302E302C2043756C747572653D6E65757472616C2C205075626C69634B6579'
    '546F6B656E3D623737613563353631393334653038395D5D02000000036B65790576616C7565'
    '01010602000000036B65790A0B'
)

EXCEPTION_NEVER_THROWN = bytes.fromhex(
    '0001000000FFFFFFFF010000000000000004010000001053797374656D2E457863657074696F'
    '6E0C00000009436C6173734E616D65074D65737361676504446174610E496E6E657245786365'
    '7074696F6E0748656C7055524C10537461636B5472616365537472696E671652656D6F746553'
    '7461636B5472616365537472696E671052656D6F7465537461636B496E6465780F4578636570'
    '74696F6E4D6574686F640748526573756C7406536F757263650D576174736F6E4275636B6574'
    '730101030301010100010001071E53797374656D2E436F6C6C656374696F6E732E4944696374'
    '696F6E6172791053797374656D2E457863657074696F6E08080206020000001053797374656D'
    '2E457863657074696F6E060300000004626F6F6D0A0A0A0A0A000000000A001513800A0A0B'
)

ARRAY_LIST_HOLDING_ITSELF = bytes.fromhex(
    '0001000000FFFFFFFF010000000000000004010000001C53797374656D2E436F6C6C65637469'
    '6F6E732E41727261794C69737403000000065F6974656D73055F73697A65085F76657273696F'
    '6E05000008080902000000020000000200000010020000000400000006030000000566697273'
    '7409010000000D020B'
)

INT_ARRAY_FROM_MINUS_ONE = bytes.fromhex(
    '0001000000FFFFFFFF01000000000000000701000000030100000003000000FFFFFFFF000807'
    '00000008000000090000000B'
)

PAIR_HOLDING_A_PAIR_WITH_A_POINT = bytes.fromhex(
    '0001000000FFFFFFFF01000000000000000401000000C80353797374656D2E436F6C6C656374'
    '696F6E732E47656E657269632E4B657956616C75655061697260325B5B53797374656D2E5374'
    '72696E672C206D73636F726C69622C2056657273696F6E3D342E302E302E302C2043756C7475'
    '72653D6E65757472616C2C205075626C69634B6579546F6B656E3D6237376135633536313933'
    '34653038395D2C5B53797374656D2E436F6C6C656374696F6E732E47656E657269632E4B6579'
    '56616C75655061697260325B5B53797374656D2E537472696E672C206D73636F726C69622C20'
    '56657273696F6E3D342E302E302E302C2043756C747572653D6E65757472616C2C205075626C'
    '69634B6579546F6B656E3D623737613563353631393334653038395D2C5B53797374656D2E44'
    '726177696E672E506F696E742C2053797374656D2E44726177696E672C2056657273696F6E3D'
    '342E302E302E302C2043756C747572653D6E65757472616C2C205075626C69634B6579546F6B'
    '656E3D623033663566376631316435306133615D5D2C206D73636F726C69622C205665727369'
    '6F6E3D342E302E302E302C2043756C747572653D6E65757472616C2C205075626C69634B6579'
    '546F6B656E3D623737613563353631393334653038395D5D02000000036B65790576616C7565'
    '0103F10153797374656D2E436F6C6C656374696F6E732E47656E657269632E4B657956616C75'
    '655061697260325B5B53797374656D2E537472696E672C206D73636F726C69622C2056657273'
    '696F6E3D342E302E302E302C2043756C747572653D6E65757472616C2C205075626C69634B65'
    '79546F6B656E3D623737613563353631393334653038395D2C5B53797374656D2E4472617769'
    '6E672E506F696E742C2053797374656D2E44726177696E672C2056657273696F6E3D342E302E'
    '302E302C2043756C747572653D6E65757472616C2C205075626C69634B6579546F6B656E3D62'
    '3033663566376631316435306133615D5D0602000000056F757465720C040000005153797374'
    '656D2E44726177696E672C2056657273696F6E3D342E302E302E302C2043756C747572653D6E'
    '65757472616C2C205075626C69634B6579546F6B656E3D623033663566376631316435306133'
    '6104FDFFFFFFF10153797374656D2E436F6C6C656374696F6E732E47656E657269632E4B6579'
    '56616C75655061697260325B5B53797374656D2E537472696E672C206D73636F726C69622C20'
    '56657273696F6E3D342E302E302E302C2043756C747572653D6E65757472616C2C205075626C'
    '69634B6579546F6B656E3D623737613563353631393334653038395D2C5B53797374656D2E44'
    '726177696E672E506F696E742C2053797374656D2E44726177696E672C2056657273696F6E3D'
    '342E302E302E302C2043756C747572653D6E65757472616C2C205075626C69634B6579546F6B'
    '656E3D623033663566376631316435306133615D5D02000000036B65790576616C7565010414'
    '53797374656D2E44726177696E672E506F696E7404000000060500000005696E6E657205FAFF'
    'FFFF1453797374656D2E44726177696E672E506F696E74020000000178017900000808040000'
    '0003000000040000000B'
)

LINK_HOLDING_A_LINK = bytes.fromhex(
    '0001000000FFFFFFFF01000000000000000C020000003C4C696E6B732C2056657273696F6E3D'
    '302E302E302E302C2043756C747572653D6E65757472616C2C205075626C69634B6579546F6B'
    '656E3D6E756C6C05010000000C53616D706C65732E4C696E6B02000000044E616D65044E6578'
    '7401040C53616D706C65732E4C696E6B02000000020000000603000000056F7574657201FCFF'
    'FFFF01000000060500000005696E6E65720A0B'
)

ARRAYS_EACH_HOLDING_THE_NEXT_TWICE = bytes.fromhex(
    '0001000000FFFFFFFF0100000000000000100100000002000000090200000009020000001002'
    '0000000200000009030000000903000000100300000002000000090400000009040000001004'
    '0000000200000009050000000905000000100500000002000000090600000009060000001006'
    '0000000200000009070000000907000000100700000002000000090800000009080000001008'
    '0000000200000009090000000909000000100900000002000000090A000000090A000000100A'
    '00000002000000090B000000090B000000100B00000002000000090C000000090C000000100C'
    '00000002000000090D000000090D000000100D00000002000000090E000000090E000000100E'
    '00000002000000090F000000090F000000100F00000002000000091000000009100000001010'
    '0000000200000009110000000911000000101100000002000000091200000009120000001012'
    '0000000200000009130000000913000000101300000002000000091400000009140000001014'
    '0000000200000009150000000915000000101500000002000000091600000009160000001016'
    '0000000200000009170000000917000000101700000002000000091800000009180000001018'
    '0000000200000009190000000919000000101900000002000000091A000000091A000000101A'
    '00000002000000091B000000091B000000101B00000002000000091C000000091C000000101C'
    '00000002000000091D000000091D000000101D00000002000000091E000000091E000000101E'
    '00000002000000091F000000091F000000101F000000010000000620000000046C6561660B'
)

TWO_THOUSAND_AND_ONE_NESTED_ARRAYS = lzma.decompress(base64.b64decode(
    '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'
))

MSCORLIB = 'mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089'

SYSTEM_DRAWING = 'System.Drawing, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a'

PAIR_WITH_A_POINT = (
    F'System.Collections.Generic.KeyValuePair`2[[System.String, {MSCORLIB}],[System.Drawing.Point, {SYSTEM_DRAWING}]]'
)

PAIR_WITH_A_PAIR = (
    F'System.Collections.Generic.KeyValuePair`2[[System.String, {MSCORLIB}],[{PAIR_WITH_A_POINT}, {MSCORLIB}]]'
)

ARRAY_LIST_CLASS_INFO = {
    'ClassName': 'System.Collections.ArrayList',
    'Members': ['_items', '_size', '_version'],
}

ARRAY_LIST_MEMBER_TYPE_INFO = {
    'TypeCodes': ['ObjectArray', 'Primitive', 'Primitive'],
    'TypeInfos': [None, 'Int32', 'Int32'],
}


class TestDotNetDeserializer(TestUnitBase):

    def test_list_of_strings_shows_its_items_and_its_spare_capacity_as_nulls(self):
        output = json.loads(LIST_OF_FIVE_STRINGS | self.load() | str)
        self.assertEqual(output, [STREAM_HEADER, LIST_OF_FIVE_STRINGS_CLASS])

    def test_list_of_strings_keeping_references_also_lists_its_item_array(self):
        output = json.loads(LIST_OF_FIVE_STRINGS | self.load(dereference=False) | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            LIST_OF_FIVE_STRINGS_CLASS,
            {
                'Type': 'ArraySingleString',
                'Data': {
                    'Length': 8,
                    'Value': ['a', 'b', 'c', 'd', 'e', None, None, None],
                },
            },
        ])

    def test_object_array_shows_a_short_null_run_as_that_many_nulls(self):
        output = json.loads(OBJECT_ARRAY_OF_SIX | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 6,
                    'Value': ['first', None, None, None, None, None],
                },
            },
        ])

    def test_object_array_shows_a_long_null_run_as_that_many_nulls(self):
        output = json.loads(OBJECT_ARRAY_OF_THREE_HUNDRED | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 300,
                    'Value': ['first', *[None] * 299],
                },
            },
        ])

    def test_rectangular_array_shows_its_values_row_by_row(self):
        output = json.loads(INT_ARRAY_OF_TWO_BY_THREE | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'BinaryArray',
                'Data': {
                    'BinaryArrayTypeEnum': 'Rectangular',
                    'Rank': 2,
                    'Lengths': [2, 3],
                    'LowerBounds': [],
                    'TypeEnum': 'Primitive',
                    'AdditionalTypeInfo': 'Int32',
                    'Value': [[1, 2, 3], [4, 5, 6]],
                },
            },
        ])

    def test_jagged_array_shows_its_inner_arrays(self):
        output = json.loads(JAGGED_INT_ARRAY | self.load() | str)
        self.assertEqual(output, [STREAM_HEADER, JAGGED_INT_ARRAY_OUTER])

    def test_jagged_array_keeping_references_also_lists_its_inner_arrays(self):
        output = json.loads(JAGGED_INT_ARRAY | self.load(dereference=False) | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            JAGGED_INT_ARRAY_OUTER,
            {
                'Type': 'ArraySinglePrimitive',
                'Data': {
                    'Length': 2,
                    'PrimitiveType': 'Int32',
                    'Value': [1, 2],
                },
            },
            {
                'Type': 'ArraySinglePrimitive',
                'Data': {
                    'Length': 3,
                    'PrimitiveType': 'Int32',
                    'Value': [3, 4, 5],
                },
            },
        ])

    def test_real_world_01(self):
        from refinery.lib.id import get_structured_data_type, Fmt
        unit = self.load(encode='hex')
        data = zlib.decompress(base64.b85decode(
            'c-muNWME+U4+J0@1bCQ$L||}baY<^fo=Z_;d1hX^jzU;!QE_H|o~@Cd0SM|SIG5&>loqAh=B1XF6eZ^9C<K%y<zyy%r&fmKXQ$@b'
            'CK(u~nWmYi85*XT8YCJgvVzPPMKxB>DYGOuu>d5);*waB$j$_^o0Azx@Pi0$AeX5#z|WnRONtA~=k@e(2?EjrAk4uAB;`N<PXy^s'
            'cl32+VA$Bt{U?zX$X7`A2=ZlMs8VBKXlP+z_yrVdc)`F>YQVtoDuIE)Y6b&?c)^@qfi?^bjMF?_978PpmtMZB?OZ5x{NsE1gRL>0'
            'DwCE^s-FIjanf>?^D1rj2iCR<IGsI_T)fS=M|6^KwSc(x<ZDOF(heKE$=fGyCd)6rJZ8_Yb@%Ju-~T!HmWEXCKW@=4Gq@wU)9Sv9'
            'X)5M#xNu7SreWkxr+D6{E6utiez)9Q`mtRpOm%}eZ`7%`MvhN?HIjC6?3pq3K%7a2=JI0ZRki&2?0WS#mau$V<mi1<HannLvS#YJ'
            'n)9!V`c}I?{P4$b_v0P1#&cu%rTS~KHtc-&{NjS8Ysv((?rztwmgy*X!}oHV>_5-FXRQ??_P+9$`<m5LA~wgld79B}o`CW?;d{3G'
            'I5>Zwdmz((*s43d!<_$Qy3G4X2cUcu%L@CicDbKJw>F)%KIPvs(Y~fe-Lly`<3do?WIn04>wfd@d&Xj)JLkE1MECk+uX7E2yis0j'
            '<Ckq|o0?Xq&ph8w*I4xPYvcP4{cO5Rujq<x-gj^2;z+wA63YK(6e)qcb29W+-5(vpnO+Omw+WqI<|X8%?rtzy%VbH*o}ZufSH(=Z'
            '$GG}%TSn6%(Qlw6>FMg{vd$@?i5mc8JO-@'
        ))
        self.assertEqual(get_structured_data_type(data), Fmt.S_DOT)
        test = json.loads(unit(data))
        self.assertEqual(len(test), 3)
        self.assertEqual(
            test[1]['Data']['LibraryName'],
            'System.Drawing, Version=2.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a'
        )
        self.assertEqual(
            test[2]['Data']['ClassInfo']['ClassName'],
            'System.Drawing.Bitmap'
        )
        self.assertEqual(
            bytes.fromhex(test[2]['Data']['Members']['Data'])[:6],
            B'\x89PNG\r\n'
        )

    def test_real_world_02(self):
        unit = self.load()
        data = json.loads(unit(zlib.decompress(base64.b85decode(
            'c-pN~-EP`Q6gEvrK)b76wAx**S}96;(TjjE7#k$Ak{KKbxG@3a2&a+Pj3>eNF#a18!>UprU>~B-*_&NYlbcPl7c2EhKF8y4zVmOc'
            'z;WE)xiHJ*#}~O$W}#zKG)3{+h3NReKyl&*<fKvMTh)5Cc6<O*Ow$;h5R}r`#>WTabb(zsLK{8s5ji0##=Fet=fZT8P_(Lo0AmDc'
            '?k1`B5kavFtE!vOKlrPwe}$`l2%Hq>QNK$P*Vj9F7JHVP=a3Yw#NDEjwZ3<?%W*$H7y9a&HK9~0Gb$_M%U=a<pB=uPcG>g#IU=K#'
            '8T`{uk(p;N?dQO&&ROqw-?F+k^j&g$>LTp?(&?te!RYb#x19+}s2x)fq=Y_3-*iB*TG_-=UGjwbYiE)Yjld_sZ;TaUM3M6}oR-os'
            'r79w~bom&~i)Sq;KdS6L^KV@%6iUoC9`>nR%+*Uag1uaQeR25i&+hEJrz*X($)}H=y|$|;Lx%^IAdBo=;+ZYlX3JHUp|{>R8(A|3'
            '{B%MxVas1?5cK%2uUllOMO(Sv?+s(~(({!u9E``oN>hSi=wom04O1u7jqJiY8;Hg*nF+IzwbYV1CKO197*P$+1whBQ2+Rn-@Zzju'
            '0%fHrLD!txY6LU55L=gSI*_A_(e|`EH^J@NowXB7ahjFhB8vuXaYHbydr0B+@p?Gyn^pz(hv!S)^Nh*VQ{vN6+HZ+s1h$nJ${#!p'
            'EChi7b88U&F53icxpJ=R7qU4vYAwF&iOo1RK`MiWD>aoY7)<b3wFkV{3kLW?U$zvD4;sF2jOw}&Eomi@<gg)$?MO*tw6sD+b?4{K'
            'O1+Vr$Q9{XC>aLO`=)Il9dTSY|IdrXr+axny`BHq%U6~Y+z}ku4syT}K|e`XWeYyMafL#e&0Bhy_a0mC_czFCN|Id@#D*mBwVV2)'
            'C7@c~(ORP|I#6_OpwMm$aIf@#ZvXHPLWyjR'
        ))))
        self.assertEqual([r['Type'] for r in data], [
            'SerializedStreamHeader',
            'BinaryLibrary',
            'SystemClassWithMembersAndTypes',
        ])

        data = data[~0]['Data']['Members']['_items'][0]['Members']

        self.assertEqual(
            data['<Bundle>k__BackingField']['Members']['_downloadedChecksum'],
            'fed577a04637410f2b84e0b680396dc6dfc4994c'
        )
        self.assertEqual(
            data['<CommandLine>k__BackingField'],
            R'"${BUNDLEDIR}\java.exe" -oxqaaaarUa6aZ8iEhpjvydyAOVH1SRnx4z1WOcCD1BkT_nJOqzA2GDJrZWjkEPcHPPomOEoJpkljY'
            R'jJudpTVxQ_IH6VJsU4UK_hOsYlntC7V6qtOlY4CtPgeCUn1bjrx-ZCEmEEoBZSaLqcxcb68WiuHAqQKzFBYZCgviU9s_Ed5-DbxqH9'
            R'6ynlc2jeE1TPvJJGZ_-cGJNh1jjVRSjErFKuG866qCz-rcAMjOCb44nCZzVnTwxyo9A-NLTQAZPV081Bj65rrZCuAC3i75ExoHRlPL'
            R'aH1jDoHlQTh8EO1o3kkVK2T4qht-s7Ap3769qEsreh_pELiYNdmLfA5ei6tIp7VVCTGZaa##'
        )

    def test_list_shows_a_string_it_holds_twice_as_that_string_both_times(self):
        output = json.loads(LIST_WITH_A_REPEATED_STRING | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': {
                        'ClassName': (
                            'System.Collections.Generic.List`1[[System.String, mscorlib, '
                            'Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]'
                        ),
                        'Members': ['_items', '_size', '_version'],
                    },
                    'MemberTypeInfo': {
                        'TypeCodes': ['StringArray', 'Primitive', 'Primitive'],
                        'TypeInfos': [None, 'Int32', 'Int32'],
                    },
                    'Members': {
                        '_items': ['alpha', 'beta', 'alpha', None],
                        '_size': 3,
                        '_version': 3,
                    },
                },
            },
        ])

    def test_list_that_also_holds_a_string_of_2_to_the_24_characters_shows_a_string_it_holds_twice_both_times(self):
        long_string = 'b' * 2 ** 24
        stream = LIST_WITH_A_REPEATED_STRING.replace(
            bytes.fromhex('060400000004') + B'beta',
            bytes.fromhex('060400000080808008') + long_string.encode('ascii'),
        )
        with self.load_logged() as (unit, log):
            output = json.loads(stream | unit | str)
        self.assertEqual((output, log), ([
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': {
                        'ClassName': (
                            'System.Collections.Generic.List`1[[System.String, mscorlib, '
                            'Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]'
                        ),
                        'Members': ['_items', '_size', '_version'],
                    },
                    'MemberTypeInfo': {
                        'TypeCodes': ['StringArray', 'Primitive', 'Primitive'],
                        'TypeInfos': [None, 'Int32', 'Int32'],
                    },
                    'Members': {
                        '_items': ['alpha', long_string, 'alpha', None],
                        '_size': 3,
                        '_version': 3,
                    },
                },
            },
        ], []))

    def test_lists_sharing_an_int_array_both_show_its_values(self):
        output = json.loads(LISTS_SHARING_AN_INT_ARRAY | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': ARRAY_LIST_CLASS_INFO,
                    'MemberTypeInfo': ARRAY_LIST_MEMBER_TYPE_INFO,
                    'Members': {
                        '_items': [
                            [1, 2, 3],
                            {
                                'MetadataId': 1,
                                'Members': {
                                    '_items': [[1, 2, 3], None, None, None],
                                    '_size': 1,
                                    '_version': 1,
                                },
                            },
                            None,
                            None,
                        ],
                        '_size': 2,
                        '_version': 2,
                    },
                },
            },
        ])

    def test_pair_shows_its_null_value_as_null(self):
        output = json.loads(PAIR_WITH_A_NULL_VALUE | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': {
                        'ClassName': (
                            'System.Collections.Generic.KeyValuePair`2[[System.String, mscorlib, '
                            'Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089],'
                            '[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, '
                            'PublicKeyToken=b77a5c561934e089]]'
                        ),
                        'Members': ['key', 'value'],
                    },
                    'MemberTypeInfo': {
                        'TypeCodes': ['String', 'String'],
                        'TypeInfos': [None, None],
                    },
                    'Members': {
                        'key': 'key',
                        'value': None,
                    },
                },
            },
        ])

    def test_exception_shows_its_null_fields_as_null(self):
        output = json.loads(EXCEPTION_NEVER_THROWN | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': {
                        'ClassName': 'System.Exception',
                        'Members': [
                            'ClassName',
                            'Message',
                            'Data',
                            'InnerException',
                            'HelpURL',
                            'StackTraceString',
                            'RemoteStackTraceString',
                            'RemoteStackIndex',
                            'ExceptionMethod',
                            'HResult',
                            'Source',
                            'WatsonBuckets',
                        ],
                    },
                    'MemberTypeInfo': {
                        'TypeCodes': [
                            'String',
                            'String',
                            'SystemClass',
                            'SystemClass',
                            'String',
                            'String',
                            'String',
                            'Primitive',
                            'String',
                            'Primitive',
                            'String',
                            'PrimitiveArray',
                        ],
                        'TypeInfos': [
                            None,
                            None,
                            'System.Collections.IDictionary',
                            'System.Exception',
                            None,
                            None,
                            None,
                            'Int32',
                            None,
                            'Int32',
                            None,
                            'Byte',
                        ],
                    },
                    'Members': {
                        'ClassName': 'System.Exception',
                        'Message': 'boom',
                        'Data': None,
                        'InnerException': None,
                        'HelpURL': None,
                        'StackTraceString': None,
                        'RemoteStackTraceString': None,
                        'RemoteStackIndex': 0,
                        'ExceptionMethod': None,
                        'HResult': -2146233088,
                        'Source': None,
                        'WatsonBuckets': None,
                    },
                },
            },
        ])

    def test_list_that_holds_itself_shows_the_inner_occurrence_as_a_reference(self):
        output = json.loads(ARRAY_LIST_HOLDING_ITSELF | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': ARRAY_LIST_CLASS_INFO,
                    'MemberTypeInfo': ARRAY_LIST_MEMBER_TYPE_INFO,
                    'Members': {
                        '_items': ['first', {'IdRef': 1}, None, None],
                        '_size': 2,
                        '_version': 2,
                    },
                },
            },
        ])

    def test_list_that_holds_itself_keeping_references_shows_the_inner_occurrence_as_a_reference_twice(self):
        output = json.loads(ARRAY_LIST_HOLDING_ITSELF | self.load(dereference=False) | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': ARRAY_LIST_CLASS_INFO,
                    'MemberTypeInfo': ARRAY_LIST_MEMBER_TYPE_INFO,
                    'Members': {
                        '_items': ['first', {'IdRef': 1}, None, None],
                        '_size': 2,
                        '_version': 2,
                    },
                },
            },
            {
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 4,
                    'Value': ['first', {'IdRef': 1}, None, None],
                },
            },
        ])

    def test_lists_that_hold_each_other_show_the_inner_occurrence_as_a_reference(self):
        stream = LISTS_SHARING_AN_INT_ARRAY.replace(
            bytes.fromhex('10 05000000 04000000 09 03000000'),
            bytes.fromhex('10 05000000 04000000 09 01000000'),
        )
        output = json.loads(stream | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': ARRAY_LIST_CLASS_INFO,
                    'MemberTypeInfo': ARRAY_LIST_MEMBER_TYPE_INFO,
                    'Members': {
                        '_items': [
                            [1, 2, 3],
                            {
                                'MetadataId': 1,
                                'Members': {
                                    '_items': [{'IdRef': 1}, None, None, None],
                                    '_size': 1,
                                    '_version': 1,
                                },
                            },
                            None,
                            None,
                        ],
                        '_size': 2,
                        '_version': 2,
                    },
                },
            },
        ])

    def test_object_arrays_that_hold_each_other_show_the_inner_occurrence_as_a_reference(self):
        stream = LISTS_SHARING_AN_INT_ARRAY.replace(
            bytes.fromhex('09 03000000 09 04000000 0D 02'),
            bytes.fromhex('09 03000000 09 05000000 0D 02'),
        ).replace(
            bytes.fromhex('10 05000000 04000000 09 03000000'),
            bytes.fromhex('10 05000000 04000000 09 02000000'),
        )
        output = json.loads(stream | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': ARRAY_LIST_CLASS_INFO,
                    'MemberTypeInfo': ARRAY_LIST_MEMBER_TYPE_INFO,
                    'Members': {
                        '_items': [[1, 2, 3], [{'IdRef': 2}, None, None, None], None, None],
                        '_size': 2,
                        '_version': 2,
                    },
                },
            },
            {
                'Type': 'ClassWithId',
                'Data': {
                    'MetadataId': 1,
                    'Members': {
                        '_items': [{'IdRef': 2}, None, None, None],
                        '_size': 1,
                        '_version': 1,
                    },
                },
            },
        ])

    def test_reference_back_to_a_refused_array_stays_a_reference_and_its_record_still_parses(self):
        stream = LISTS_SHARING_AN_INT_ARRAY.replace(
            bytes.fromhex('0F 03000000 03000000 08 01000000 02000000 03000000'),
            bytes.fromhex('0F 03000000 01000020 08'),
        )
        output = json.loads(stream | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': ARRAY_LIST_CLASS_INFO,
                    'MemberTypeInfo': ARRAY_LIST_MEMBER_TYPE_INFO,
                    'Members': {
                        '_items': [
                            {'IdRef': 3},
                            {
                                'MetadataId': 1,
                                'Members': {
                                    '_items': [{'IdRef': 3}, None, None, None],
                                    '_size': 1,
                                    '_version': 1,
                                },
                            },
                            None,
                            None,
                        ],
                        '_size': 2,
                        '_version': 2,
                    },
                },
            },
        ])

    def test_string_that_a_refused_record_referred_to_still_shows(self):
        stream = EXCEPTION_NEVER_THROWN.replace(
            bytes.fromhex('06 02000000 10 53797374656D2E457863657074696F6E'),
            bytes.fromhex('09 02000000'),
        ).replace(
            bytes.fromhex('0A 0A 0B'),
            bytes.fromhex('0A 0F 04000000 01000000 11 06 02000000 10 53797374656D2E457863657074696F6E 0B'),
        )
        output = json.loads(stream | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'BinaryObjectString',
                'Data': {
                    'Value': 'System.Exception',
                },
            },
        ])

    def test_array_with_a_negative_lower_bound_shows_it_as_negative(self):
        output = json.loads(INT_ARRAY_FROM_MINUS_ONE | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'BinaryArray',
                'Data': {
                    'BinaryArrayTypeEnum': 'SingleOffset',
                    'Rank': 1,
                    'Lengths': [3],
                    'LowerBounds': [-1],
                    'TypeEnum': 'Primitive',
                    'AdditionalTypeInfo': 'Int32',
                    'Value': [7, 8, 9],
                },
            },
        ])

    def test_arrays_that_hold_each_other_show_the_inner_occurrence_as_a_reference_when_a_later_array_reuses_an_id(self):
        stream = OBJECT_ARRAY_OF_SIX.replace(
            bytes.fromhex('10 01000000 06000000 06 02000000 05 6669727374 0D 05'),
            bytes.fromhex(
                '10 02000000 01000000 09 03000000'
                '10 03000000 01000000 09 02000000'
                '10 02000000 00000000'
            ),
        )
        output = json.loads(stream | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 1,
                    'Value': [[{'IdRef': 2}]],
                },
            },
            {
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 0,
                    'Value': [],
                },
            },
        ])

    def test_pair_holding_a_pair_from_another_library_shows_the_inner_pair_and_that_library(self):
        output = json.loads(PAIR_HOLDING_A_PAIR_WITH_A_POINT | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'BinaryLibrary',
                'Data': {
                    'LibraryId': 4,
                    'LibraryName': SYSTEM_DRAWING,
                },
            },
            {
                'Type': 'SystemClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': {
                        'ClassName': PAIR_WITH_A_PAIR,
                        'Members': ['key', 'value'],
                    },
                    'MemberTypeInfo': {
                        'TypeCodes': ['String', 'SystemClass'],
                        'TypeInfos': [None, PAIR_WITH_A_POINT],
                    },
                    'Members': {
                        'key': 'outer',
                        'value': {
                            'ClassInfo': {
                                'ClassName': PAIR_WITH_A_POINT,
                                'Members': ['key', 'value'],
                            },
                            'MemberTypeInfo': {
                                'TypeCodes': ['String', 'Class'],
                                'TypeInfos': [None, {'TypeName': 'System.Drawing.Point', 'LibraryId': 4}],
                            },
                            'Members': {
                                'key': 'inner',
                                'value': {
                                    'ClassInfo': {
                                        'ClassName': 'System.Drawing.Point',
                                        'Members': ['x', 'y'],
                                    },
                                    'MemberTypeInfo': {
                                        'TypeCodes': ['Primitive', 'Primitive'],
                                        'TypeInfos': ['Int32', 'Int32'],
                                    },
                                    'LibraryId': 4,
                                    'Members': {'x': 3, 'y': 4},
                                },
                            },
                        },
                    },
                },
            },
        ])

    def test_struct_holding_a_struct_of_its_own_type_shows_both(self):
        output = json.loads(LINK_HOLDING_A_LINK | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'BinaryLibrary',
                'Data': {
                    'LibraryId': 2,
                    'LibraryName': 'Links, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null',
                },
            },
            {
                'Type': 'ClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': {
                        'ClassName': 'Samples.Link',
                        'Members': ['Name', 'Next'],
                    },
                    'MemberTypeInfo': {
                        'TypeCodes': ['String', 'Class'],
                        'TypeInfos': [None, {'TypeName': 'Samples.Link', 'LibraryId': 2}],
                    },
                    'LibraryId': 2,
                    'Members': {
                        'Name': 'outer',
                        'Next': {
                            'MetadataId': 1,
                            'Members': {'Name': 'inner', 'Next': None},
                        },
                    },
                },
            },
        ])

    def test_arrays_that_each_hold_the_next_twice_show_each_array_once_and_then_as_a_reference(self):
        value = ['leaf']
        for next_array in range(31, 1, -1):
            value = [value, {'IdRef': next_array}]
        with self.load_logged() as (unit, log):
            output = json.loads(ARRAYS_EACH_HOLDING_THE_NEXT_TWICE | unit | str)
        self.assertEqual((output, log), ([
            STREAM_HEADER,
            {
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 2,
                    'Value': value,
                },
            },
        ], [
            'Showing every reference in full would take more than 16777216 values; '
            'an object shows as a reference after its first appearance.',
        ]))

    def test_two_thousand_and_one_nested_arrays_show_as_entries_of_one_hundred_nested_arrays_and_a_last_one(self):
        entries = []
        for first in range(1, 2002, 100):
            if first < 2001:
                value = [{'IdRef': first + 100}]
                for _ in range(99):
                    value = [value]
            else:
                value = ['leaf']
            entries.append({
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 1,
                    'Value': value,
                },
            })
        with self.load_logged() as (unit, log):
            output = json.loads(TWO_THOUSAND_AND_ONE_NESTED_ARRAYS | unit | str)
        self.assertEqual((output, log), ([STREAM_HEADER, *entries], [
            'Objects nested more than 100 levels deep show as a reference and as an entry of their own.',
        ]))

    def test_array_nested_past_the_limit_that_the_root_also_holds_shows_in_full_once_when_objects_repeat_past_the_budget(self):
        long_string = 'b' * 2 ** 24
        stream = TWO_THOUSAND_AND_ONE_NESTED_ARRAYS.replace(
            bytes.fromhex('1001000000010000000902000000'),
            bytes.fromhex('10010000000200000009020000000965000000'),
        ).replace(
            bytes.fromhex('10D10700000100000006D2070000046C656166'),
            bytes.fromhex('10D10700000200000006D207000080808008') + long_string.encode('ascii') + bytes.fromhex('09D2070000'),
        )
        entries = []
        for first in range(1, 2002, 100):
            if first == 1:
                value = [{'IdRef': 101}]
                for _ in range(98):
                    value = [value]
                value = [value, {'IdRef': 101}]
            elif first < 2001:
                value = [{'IdRef': first + 100}]
                for _ in range(99):
                    value = [value]
            else:
                value = [long_string, {'IdRef': 2002}]
            entries.append({
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 1 if 1 < first < 2001 else 2,
                    'Value': value,
                },
            })
        with self.load_logged() as (unit, log):
            output = json.loads(stream | unit | str)
        self.assertEqual((output, log), ([STREAM_HEADER, *entries], [
            'Showing every reference in full would take more than 16777216 values; '
            'an object shows as a reference after its first appearance.',
            'Objects nested more than 100 levels deep show as a reference and as an entry of their own.',
        ]))

    @backlog
    def test_struct_holding_a_chain_of_150_structs_of_its_own_type_shows_them_in_entries_of_at_most_51(self):
        links = b''.join(
            b'\x01' + (-2 * k - 2).to_bytes(4, 'little', signed=True) + (1).to_bytes(4, 'little')
            + b'\x06' + (2 * k + 3).to_bytes(4, 'little') + b'\x05inner'
            for k in range(1, 151)
        )
        stream = LINK_HOLDING_A_LINK.replace(bytes.fromhex('01FCFFFFFF01000000060500000005696E6E6572'), links)

        def chain(first: int, last: int):
            following = {'IdRef': 2 ** 32 - 2 * last - 4} if last < 150 else None
            for _ in range(first, last + 1):
                following = {'MetadataId': 1, 'Members': {'Name': 'inner', 'Next': following}}
            return following

        output = json.loads(stream | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'BinaryLibrary',
                'Data': {
                    'LibraryId': 2,
                    'LibraryName': 'Links, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null',
                },
            },
            {
                'Type': 'ClassWithMembersAndTypes',
                'Data': {
                    'ClassInfo': {
                        'ClassName': 'Samples.Link',
                        'Members': ['Name', 'Next'],
                    },
                    'MemberTypeInfo': {
                        'TypeCodes': ['String', 'Class'],
                        'TypeInfos': [None, {'TypeName': 'Samples.Link', 'LibraryId': 2}],
                    },
                    'LibraryId': 2,
                    'Members': {
                        'Name': 'outer',
                        'Next': chain(1, 50),
                    },
                },
            },
            {
                'Type': 'ClassWithId',
                'Data': chain(51, 101),
            },
            {
                'Type': 'ClassWithId',
                'Data': chain(102, 150),
            },
        ])

    def test_object_array_that_holds_itself_shows_the_inner_occurrence_as_a_reference(self):
        stream = OBJECT_ARRAY_OF_SIX.replace(
            bytes.fromhex('06 02000000 05 6669727374'),
            bytes.fromhex('09 01000000'),
        )
        output = json.loads(stream | self.load() | str)
        self.assertEqual(output, [
            STREAM_HEADER,
            {
                'Type': 'ArraySingleObject',
                'Data': {
                    'Length': 6,
                    'Value': [{'IdRef': 1}, None, None, None, None, None],
                },
            },
        ])
