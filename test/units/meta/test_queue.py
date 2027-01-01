from refinery.lib.loader import load_pipeline as L
from .. import TestUnitBase


class TestQueue(TestUnitBase):

    def test_variables_are_available(self):
        data = B'{"foo":"X","bar":"Y"}'
        pipeline = L('xtjson [| rex . [| qb var:path ]]')
        out = pipeline(data)
        self.assertEqual(out, B'XfooYbar')

    def test_inserted_chunks_are_visible(self):
        pipeline = L('emit AA | push [| qb BB | pop a b | pf {a}{b} ]')
        self.assertEqual(pipeline(), b'AABB')

    def test_qf_data_argument_refers_to_first_visible_chunk(self):
        pipeline = L('emit a b [| scope 1 | qf c:: ]')
        self.assertEqual([bytes(c) for c in pipeline], [b'b', b'a', b'b'])

    def test_qb_data_argument_refers_to_first_visible_chunk(self):
        pipeline = L('emit a b [| scope 1 | qb c:: ]')
        self.assertEqual([bytes(c) for c in pipeline], [b'a', b'b', b'b'])
