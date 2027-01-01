from .. import TestUnitBase


class TestJAMV(TestUnitBase):

    def test_simple(self):
        pl = self.load_pipeline('emit R ry The Bina efine [| jamv c{size} | pf {c3} {c4}{c2} {c1}{c5}{c2} ]')
        self.assertEqual(pl | str, 'The Binary Refinery')

    def test_variable_inside_the_name_expression_is_not_kept(self):
        for name, variable in {
            'n{k}'  : 'n7',
            'n{k+1}': 'n8',
        }.items():
            with self.subTest(name=name):
                chunk, = self.load_pipeline(F'emit foo [| put k 7 | jamv {name} ]') | []
                self.assertEqual(chunk[variable], B'foo')
                self.assertNotIn('k', chunk.meta.keys())
