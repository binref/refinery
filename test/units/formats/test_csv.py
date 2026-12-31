import inspect
import json

from .. import TestUnitBase


class TestCSVConverter(TestUnitBase):

    def test_basic(self):
        @inspect.getdoc
        class data:
            R"""
            systemname,timeGenerated,scriptblock,foo,owner,"uk_foo",sourceName
            KAREN,"2021-09-30T12:19:39.989Z","$MultiLine = @()
            Get-ChildItem C:\ | select ""Name"" | ForEach-Object {
                Write-Output $_.Name
            }",12,"NT AUTHORITY\SYSTEM | S-1-5-18","1/2/3/4","Microsoft-Windows-PowerShell"
            OLIVER,"2021-09-30T12:29:19.079Z","$MultiLine = @()
            Get-ChildItem C:\ | select ""Name"" | ForEach-Object {
                Write-Output $_.Name
            }",17,"NT AUTHORITY\SYSTEM | S-1-5-18","1/2/3/4","Microsoft-Windows-PowerShell"
            RAE,"2021-09-30T11:07:23.662Z","$MultiLine = @()
            Get-ChildItem C:\ | select ""Name"" | ForEach-Object {
                Write-Output $_.Name
            }",1,"NT AUTHORITY\SYSTEM | S-1-5-18","1/2/3/4","Microsoft-Windows-PowerShell"
            """
        unit = self.load()
        result = [json.loads(t) for t in data | unit]
        self.assertEqual(result[1]['systemname'], 'OLIVER')
        self.assertEqual(result[1]['timeGenerated'], '2021-09-30 12:29:19')
        self.assertEqual(result[2]['owner'], R'NT AUTHORITY\SYSTEM | S-1-5-18')
        self.assertEqual(result[0]['foo'], 12)

    def test_reverse_as_list(self):
        data = [{
            'Name': 'Alice',
            'Role': 'Director',
        }, {
            'Name': 'Henry',
            'Role': 'Manager',
        }, {
            'Name': 'Sally',
            'Role': 'Programmer',
        }, {
            'Name': 'Morty',
            'Role': 'Programmer',
        }]
        for encoded in (
            json.dumps(data),
            '\n'.join(json.dumps(line, indent=None, separators=(',', ':')) for line in data),
        ):
            csv = encoded | self.load(reverse=True) | str
            self.assertListEqual(csv.splitlines(), [
                'Name,Role',
                'Alice,Director',
                'Henry,Manager',
                'Sally,Programmer',
                'Morty,Programmer',
            ])

    def test_reverse_as_dict(self):
        data = {
            'Alice': 'Director',
            'Henry': 'Manager',
            'Sally': 'Programmer',
            'Morty': 'Programmer',
        }
        csv = json.dumps(data) | self.load(reverse=True) | str
        self.assertListEqual(csv.splitlines(), [
            'Name,Value',
            'Alice,Director',
            'Henry,Manager',
            'Sally,Programmer',
            'Morty,Programmer',
        ])

    def test_reverse_writes_rows_of_mixed_lists(self):
        csv = B'[["a", 1], [2, 3]]' | self.load(reverse=True) | str
        self.assertListEqual(csv.splitlines(), ['a,1', '2,3'])

    def test_reverse_refuses_rows_that_are_neither_lists_nor_objects(self):
        with self.assertRaises(ValueError):
            B'["ab"]' | self.load(reverse=True) | None
