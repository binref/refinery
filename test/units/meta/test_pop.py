from .. import TestUnitBase
from refinery.lib.loader import load_pipeline as L


class TestPop(TestUnitBase):

    def test_error_when_variables_cannot_be_assigned(self):
        pl = self.ldu('push') [ self.ldu('rex', 'XX(.)', '{1}') | self.load('oops') ] # noqa
        with self.assertRaises(Exception):
            b'TEST' | pl | None

    def test_regression_pop_does_not_key_error(self):
        pl = L('emit FOO | rex . [| push [| put k XO | pop ]| pf {k} ]')
        self.assertEqual(pl(), B'XOXOXO')

    def test_push_push_pop_pop(self):
        pl = L('emit FOO [| push | push | snip 0 | pop a | cca v:a | pop b | pf {}/{a}/{b} ]')
        self.assertEqual(pl(), B'FOO/{a}/FOOF')

    def test_push_pop_in_nested_tree(self):
        pl = L('emit REFINE [| push | rex (.)(..) {1} {2} [[| pop one two ]| repl v:one v:two | sep ]]')
        self.assertEqual(pl(), B'EFEFINE\nREFNENE')

    def test_a_step_on_a_picked_variable_can_use_another_variable_of_the_chunk(self):
        pl = L('emit A B [| put k 1 | put x s:ABC | pop y=x:xor[var:k] | pf {y} ]')
        self.assertEqual(pl(), B'@CB')
