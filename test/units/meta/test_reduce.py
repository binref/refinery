import pytest

from refinery.lib.loader import load_pipeline as L
from .. import TestUnitBase


class TestReduce(TestUnitBase):

    def test_concatenation(self):
        pl = L('emit 5 4 3 2 1 0 [| reduce cca[var:t] ]')
        self.assertEqual(pl(), B'012345')

    def test_finalized_pipeline(self):
        pl = L('emit 5 4 3 2 1 0 [| reduce t:var ]')
        self.assertEqual(pl(), B'5')

    def test_variables_are_retained(self):
        pl = L('emit +Y X X X [| put q index | reduce pf[{q}{}{t}] ]')
        self.assertEqual(pl(), B'3X2X1X+Y')

    def test_addition(self):
        pl = L('emit 12 20 8 10000 [| pack -B4 | reduce add[t] | pack -RB4 ]')
        self.assertEqual(pl(), b'10040')

    @pytest.mark.exhaustive
    def test_regression(self):
        pl = 'emit range::18 | chop 1 [| reduce add[t] ]'
        for k in range(2000):
            chunk = next(self.load_pipeline(pl, clear_cache=True))
            self.assertEqual(chunk, B'\x99', F'race after {k} rounds')

    def test_just_parameter(self):
        def p(n):
            return n * (n - 1) // 2
        chunk = next(self.load_pipeline(
            'emit range::9 | chop 1 ['
            '| put x le:c:'
            '| reduce add[t] -j 2 | pick 0 0: | pop a:le'
            '| reduce add[t] -j 2 | pick 0 0: | pop b:le'
            '| reduce add[t] | put c le:c:: ]'))
        self.assertEqual(chunk['a'], p(3))
        self.assertEqual(chunk['b'], p(5))
        self.assertEqual(chunk['c'], p(9))
        self.assertEqual(chunk['x'], 0)

    def test_reduce_in_pushed_frame_leaves_the_original_for_pop(self):
        pl = L('emit FOO [| push [| chop 1 | reduce cca[var:t] | pop k ]| cca v:k ]')
        self.assertEqual(pl(), B'FOOOOF')
