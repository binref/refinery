from __future__ import annotations

import inspect

from test import TestBase, backlog, lines_executed, opportunity, wontfix

from refinery.lib.scripts import Node, _remove_from_parent
from refinery.lib.scripts.ps1.analysis.aliasdef import AliasDefinition, extract_alias_definition
from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache
from refinery.lib.scripts.ps1.analysis.blocks import build_block_model
from refinery.lib.scripts.ps1.analysis.cfg import build_control_flow_model
from refinery.lib.scripts.ps1.analysis.commands import (
    CommandKind,
    Denotation,
    Ps1CommandModel,
    build_command_model,
)
from refinery.lib.scripts.ps1.analysis.dominance import build_dominance
from refinery.lib.scripts.ps1.analysis.world import WorldRole
from refinery.lib.scripts.ps1.ast import get_command_name
from refinery.lib.scripts.ps1.model import (
    Ps1AssignmentExpression,
    Ps1CommandInvocation,
    Ps1Script,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser

from test.lib.scripts.ps1.deobfuscation import TestPs1
from test.lib.scripts.ps1.test_oracle import CLAIM_TRANSCRIPTS


def _script(source: str) -> Ps1Script:
    return Ps1Parser(source).parse()


def _use(tree: Ps1Script, name: str) -> Ps1CommandInvocation:
    return next(
        node for node in tree.walk()
        if isinstance(node, Ps1CommandInvocation) and get_command_name(node) == name
    )


def _sole_invocation(tree: Ps1Script) -> Ps1CommandInvocation:
    invocation, = (node for node in tree.walk() if isinstance(node, Ps1CommandInvocation))
    return invocation


def _denotation(source: str, name: str) -> Denotation:
    tree = _script(source)
    return Ps1ModelCache(tree).commands.denotation(_use(tree, name))


def _world_role(source: str, name: str) -> WorldRole:
    tree = _script(source)
    return Ps1ModelCache(tree).commands.world_role(_use(tree, name))


def _sole_world_role(source: str) -> WorldRole:
    tree = _script(source)
    return Ps1ModelCache(tree).commands.world_role(_sole_invocation(tree))


def _binding(source: str) -> tuple[str, str | None, bool, bool, bool] | None:
    definition = extract_alias_definition(_sole_invocation(_script(source)))
    if definition is None:
        return None
    return (
        definition.name,
        definition.target,
        definition.refuse,
        definition.wildcard,
        definition.throws_if_bound,
    )


def _implicated(source: str, name: str) -> frozenset[tuple[str, str | None]]:
    tree = _script(source)
    model = Ps1ModelCache(tree).commands
    return frozenset(
        (definition.name, definition.target)
        for definition in model.implicated_definitions(_use(tree, name))
    )


def _every_definition(source: str) -> tuple[tuple[str, str | None], ...]:
    model = Ps1ModelCache(_script(source)).commands
    return tuple(
        (definition.name, definition.target)
        for definition in model.every_alias_definition()
    )


def _definitions_for(source: str, name: str) -> tuple[tuple[str, str | None], ...]:
    model = Ps1ModelCache(_script(source)).commands
    return tuple(
        (definition.name, definition.target)
        for definition in model.alias_definitions(name)
    )


def _binding_only(source: str) -> bool:
    model = Ps1ModelCache(_script(source)).commands
    definition, = model.every_alias_definition()
    return model.binding_only_definition(definition)


def _introspected(source: str) -> frozenset[str] | None:
    return Ps1ModelCache(_script(source)).commands.introspected_names()


def _reads_success(source: str) -> bool:
    return Ps1ModelCache(_script(source)).commands.reads_command_success()


def _unread_bindings(source: str) -> tuple[Node, ...]:
    return tuple(Ps1ModelCache(_script(source)).commands.unread_alias_bindings())


def _unread_bindings_reaching(source: str, name: str) -> tuple[Node, ...]:
    tree = _script(source)
    model = Ps1ModelCache(tree).commands
    return tuple(model.unread_alias_bindings_reaching(_use(tree, name)))


class TestPs1CommandDenotation(TestBase):

    def test_a_builtin_alias_resolves_to_its_cmdlet(self):
        self.assertEqual(
            _denotation('gci', 'gci'),
            Denotation(CommandKind.ALIAS, 'Get-ChildItem'))
        self.assertEqual(
            _denotation('echo', 'echo'),
            Denotation(CommandKind.ALIAS, 'Write-Output'))

    def test_a_builtin_alias_wins_over_a_function_of_the_same_name(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                function echo { 'x' }
                echo
            """), 'echo'),
            Denotation(CommandKind.ALIAS, 'Write-Output'))

    def test_a_function_wins_over_a_cmdlet_of_the_same_name(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                function Get-Content { 'x' }
                Get-Content
            """), 'Get-Content'),
            Denotation(CommandKind.FUNCTION, 'Get-Content'))

    def test_a_function_namespace_assignment_takes_the_name_from_its_cmdlet(self):
        self.assertEqual(
            _denotation('Get-ChildItem', 'Get-ChildItem'),
            Denotation(CommandKind.CMDLET, 'Get-ChildItem'))
        self.assertNotEqual(
            _denotation(inspect.cleandoc("""
                ${function:Get-ChildItem} = { 'x' }
                Get-ChildItem
            """), 'Get-ChildItem'),
            Denotation(CommandKind.CMDLET, 'Get-ChildItem'))

    def test_a_builtin_alias_wins_over_a_function_namespace_assignment(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                ${function:gci} = { 'x' }
                gci
            """), 'gci'),
            Denotation(CommandKind.ALIAS, 'Get-ChildItem'))

    def test_a_cmdlet_named_directly_denotes_its_canonical_spelling(self):
        self.assertEqual(
            _denotation('get-childitem', 'get-childitem'),
            Denotation(CommandKind.CMDLET, 'Get-ChildItem'))

    def test_a_cmdlet_named_in_noncanonical_casing_denotes_its_canonical_spelling(self):
        self.assertEqual(
            _denotation('GeT-ChIlDiTeM', 'GeT-ChIlDiTeM'),
            Denotation(CommandKind.CMDLET, 'Get-ChildItem'))

    def test_a_script_alias_resolves_to_its_target_positional_named_and_mixed(self):
        expected = Denotation(CommandKind.ALIAS, 'Get-Process')
        for source in (
            inspect.cleandoc("""
                Set-Alias foo Get-Process
                foo
            """),
            inspect.cleandoc("""
                Set-Alias -Name foo -Value Get-Process
                foo
            """),
            inspect.cleandoc("""
                Set-Alias foo -Value Get-Process
                foo
            """),
        ):
            with self.subTest(source=source):
                self.assertEqual(_denotation(source, 'foo'), expected)

    def test_a_use_before_its_alias_definition_denotes_no_command(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                foo
                Set-Alias foo Get-Process
            """), 'foo'),
            Denotation(CommandKind.NOTHING, None))

    def test_an_alias_defined_in_a_function_body_does_not_reach_an_outer_use(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                function f { Set-Alias foo Get-Process }
                foo
            """), 'foo'),
            Denotation(CommandKind.NOTHING, None))

    def test_a_cycle_of_aliases_denotes_no_command_and_terminates(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                Set-Alias a b
                Set-Alias b a
                a
            """), 'a'),
            Denotation(CommandKind.NOTHING, None))

    def test_an_alias_whose_target_is_a_wildcard_denotes_no_command(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                Set-Alias foo Get-*
                foo
            """), 'foo'),
            Denotation(CommandKind.NOTHING, None))

    def test_a_set_alias_onto_an_existing_builtin_alias_is_unknown(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                Set-Alias gci Get-Process
                gci
            """), 'gci'),
            Denotation(CommandKind.UNKNOWN, None))

    @opportunity
    def test_a_forced_set_alias_of_a_fresh_name_binds_it_to_its_target(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                Set-Alias foo Get-Process -Force
                foo
            """), 'foo'),
            Denotation(CommandKind.ALIAS, 'Get-Process'),
        )

    @opportunity
    def test_a_set_alias_carrying_an_option_binds_a_fresh_name_to_its_target(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                Set-Alias foo Get-Process -Option ReadOnly
                foo
            """), 'foo'),
            Denotation(CommandKind.ALIAS, 'Get-Process'),
        )

    def test_a_computed_command_name_is_unknown(self):
        tree = _script("& ('Write' + '-Output')")
        invocation = next(
            node for node in tree.walk() if isinstance(node, Ps1CommandInvocation))
        self.assertEqual(
            Ps1ModelCache(tree).commands.denotation(invocation),
            Denotation(CommandKind.UNKNOWN, None))


class TestPs1AModuleQualifiedNameDenotesTheCommandOfThatModule(TestBase):

    def test_a_name_qualified_by_the_module_of_its_cmdlet_denotes_the_cmdlet(self):
        for source, name, target in (
            (
                "Microsoft.PowerShell.Utility\\Write-Output 'x'",
                'Microsoft.PowerShell.Utility\\Write-Output',
                'Write-Output',
            ),
            (
                "& 'microsoft.powershell.utility\\set-alias' zzq Write-Host",
                'microsoft.powershell.utility\\set-alias',
                'Set-Alias',
            ),
        ):
            with self.subTest(source):
                self.assertEqual(_denotation(source, name), Denotation(CommandKind.CMDLET, target))

    def test_a_name_qualified_by_another_module_is_unknown(self):
        self.assertEqual(
            _denotation(
                "Microsoft.PowerShell.Core\\Write-Output 'x'",
                'Microsoft.PowerShell.Core\\Write-Output',
            ),
            Denotation(CommandKind.UNKNOWN, None))

    def test_a_qualified_name_whose_bare_spelling_the_script_takes_over_is_unknown(self):
        for source in (
            inspect.cleandoc("""
                function Write-Output { 'f' }
                Microsoft.PowerShell.Utility\\Write-Output 'x'
            """),
            inspect.cleandoc("""
                Set-Alias Write-Output Write-Host
                Microsoft.PowerShell.Utility\\Write-Output 'x'
            """),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, 'Microsoft.PowerShell.Utility\\Write-Output'),
                    Denotation(CommandKind.UNKNOWN, None))


class TestPs1CommandWorldRole(TestBase):

    def test_a_leak_named_directly_is_a_leak(self):
        for source, name in (
            ('Invoke-Expression $payload', 'Invoke-Expression'),
            ('iex $payload', 'iex'),
            ('Invoke-Command -ScriptBlock $sb', 'Invoke-Command'),
        ):
            with self.subTest(source):
                self.assertEqual(_world_role(source, name), WorldRole.LEAK)

    def test_a_script_alias_to_a_leak_is_a_leak(self):
        for source, name in (
            (inspect.cleandoc("""
                Set-Alias e iex
                e $payload
            """), 'e'),
            (inspect.cleandoc("""
                Set-Alias run Invoke-Expression
                run $payload
            """), 'run'),
            (inspect.cleandoc("""
                Set-Alias a b
                Set-Alias b iex
                a $payload
            """), 'a'),
        ):
            with self.subTest(source):
                self.assertEqual(_world_role(source, name), WorldRole.LEAK)

    def test_a_forced_script_alias_to_a_leak_is_a_leak_or_unknown(self):
        self.assertIn(
            _world_role(inspect.cleandoc("""
                Set-Alias e Invoke-Expression -Force
                e $payload
            """), 'e'),
            (WorldRole.LEAK, WorldRole.UNKNOWN),
        )

    @opportunity
    def test_a_forced_script_alias_to_a_leak_is_a_leak(self):
        self.assertEqual(
            _world_role(inspect.cleandoc("""
                Set-Alias e Invoke-Expression -Force
                e $payload
            """), 'e'), WorldRole.LEAK
        )

    @opportunity
    def test_a_script_alias_carrying_an_option_to_a_harmless_command_leaves_the_world_alone(self):
        source = inspect.cleandoc("""
            Set-Alias e Get-Date -Option ReadOnly
            e $payload
        """)
        self.assertEqual(_world_role(source, 'e'), WorldRole.NONE)

    def test_a_script_alias_to_a_type_system_mutator_is_a_mutation(self):
        source = inspect.cleandoc("""
            Set-Alias utd Update-TypeData
            utd -TypeName System.String -MemberName M
        """)
        self.assertEqual(_world_role(source, 'utd'), WorldRole.MUTATION)

    def test_a_script_alias_to_an_aliasing_cmdlet_is_an_identity_change(self):
        source = inspect.cleandoc("""
            Set-Alias mkalias New-Alias
            mkalias gd Get-Date
        """)
        self.assertEqual(_world_role(source, 'mkalias'), WorldRole.IDENTITY)

    def test_an_alias_defined_outside_a_block_reaches_a_use_inside_it(self):
        source = inspect.cleandoc("""
            Set-Alias e iex
            @(1) | ForEach-Object { e $payload }
        """)
        self.assertEqual(_world_role(source, 'e'), WorldRole.LEAK)

    def test_a_leak_inside_a_function_body_is_a_leak(self):
        self.assertEqual(_world_role('function f { iex $payload }', 'iex'), WorldRole.LEAK)

    def test_a_mutator_reached_through_a_pipeline_is_a_mutation(self):
        source = '$x | Add-Member -MemberType ScriptProperty -Name M -Value { 1 }'
        self.assertEqual(_world_role(source, 'Add-Member'), WorldRole.MUTATION)

    @opportunity
    def test_a_script_alias_of_a_mutators_name_to_a_harmless_command_leaves_the_world_alone(self):
        source = inspect.cleandoc("""
            Set-Alias Update-TypeData Get-Date
            Update-TypeData -TypeName System.String
        """)
        self.assertEqual(_world_role(source, 'Update-TypeData'), WorldRole.NONE)

    def test_opaque_dispatch_is_unknown(self):
        for source in ('& $f', '. $f', '& $env:x'):
            with self.subTest(source):
                self.assertEqual(_sole_world_role(source), WorldRole.UNKNOWN)

    def test_running_another_script_file_is_a_leak(self):
        for source in (". 'helper.ps1'", "& '.\\stage2.ps1'", 'stage2.ps1', '. helper'):
            with self.subTest(source):
                self.assertEqual(_sole_world_role(source), WorldRole.LEAK)

    def test_a_command_outside_the_collected_metadata_leaves_the_world_alone(self):
        for source, name in (
            ('Some-Unknown-Command $payload', 'Some-Unknown-Command'),
            ('curl.exe $url', 'curl.exe'),
        ):
            with self.subTest(source):
                self.assertEqual(_world_role(source, name), WorldRole.NONE)

    def test_an_inline_scriptblock_leaves_the_world_alone(self):
        self.assertEqual(_sole_world_role('&{ $x + 1 }'), WorldRole.NONE)

    def test_a_binding_the_model_could_not_read_through_is_unknown(self):
        for source, name in (
            (inspect.cleandoc("""
                Set-Alias gci Invoke-Expression
                gci $payload
            """), 'gci'),
            (inspect.cleandoc("""
                ${function:Get-Date} = $blk
                Get-Date
            """), 'Get-Date'),
            (inspect.cleandoc("""
                e $payload
                Set-Alias e iex
            """), 'e'),
            (inspect.cleandoc("""
                function f { Set-Alias e iex }
                e $payload
            """), 'e'),
        ):
            with self.subTest(source):
                self.assertEqual(_world_role(source, name), WorldRole.UNKNOWN)

    def test_a_binding_that_names_no_command_at_all_leaves_the_world_alone(self):
        for source, name in (
            (inspect.cleandoc("""
                Set-Alias e Invoke-*
                e $payload
            """), 'e'),
            (inspect.cleandoc("""
                Set-Alias a b
                Set-Alias b a
                a $payload
            """), 'a'),
        ):
            with self.subTest(source):
                self.assertEqual(_world_role(source, name), WorldRole.NONE)


class TestPs1WorldRoleAgreement(TestBase):

    _SHAPES = (
        ('Invoke-Expression $payload', WorldRole.LEAK),
        ('iex $payload', WorldRole.LEAK),
        ("& 'global:iex' $payload", WorldRole.LEAK),
        ("& 'Microsoft.PowerShell.Utility\\Invoke-Expression' $payload", WorldRole.LEAK),
        ('Invoke-Command -ScriptBlock $sb', WorldRole.LEAK),
        ('icm -ScriptBlock $sb', WorldRole.LEAK),
        ('Start-Job -ScriptBlock $sb', WorldRole.LEAK),
        ('Start-ThreadJob -ScriptBlock $sb', WorldRole.LEAK),
        ("& '.\\stage2.ps1'", WorldRole.LEAK),
        ('stage2.ps1', WorldRole.LEAK),
        (". 'helper.ps1'", WorldRole.LEAK),
        ('. helper', WorldRole.LEAK),
        ('Update-TypeData -TypeName System.String -MemberName M', WorldRole.MUTATION),
        ('Add-Type -TypeDefinition $source', WorldRole.MUTATION),
        ('Import-Module Foo', WorldRole.MUTATION),
        ('ipmo Foo', WorldRole.MUTATION),
        ('New-Module -ScriptBlock $sb', WorldRole.MUTATION),
        ('Add-Member -InputObject $o -Name N -Value { 1 }', WorldRole.MUTATION),
        ('Set-Alias gd Get-Date', WorldRole.IDENTITY),
        ('sal gd Get-Date', WorldRole.IDENTITY),
        ('New-Alias gd Get-Date', WorldRole.IDENTITY),
        ('Remove-Alias gd', WorldRole.IDENTITY),
        ('Import-Alias .\\aliases.csv', WorldRole.IDENTITY),
        ('Set-Item alias:utd Update-TypeData', WorldRole.IDENTITY),
        ("Set-Item 'Microsoft.PowerShell.Core\\Function::Get-Date' -Value 1", WorldRole.IDENTITY),
        ('& $f', WorldRole.UNKNOWN),
        ('. $f', WorldRole.UNKNOWN),
        ('& $env:x', WorldRole.UNKNOWN),
        ('Get-ChildItem -Recurse', WorldRole.NONE),
        ('Write-Output $x', WorldRole.NONE),
        ('Get-Content .\\notes.txt', WorldRole.NONE),
        ('Some-Unknown-Command $payload', WorldRole.NONE),
        ('&{ 42 }', WorldRole.NONE),
    )

    def test_both_readers_agree_on_every_shape_the_world_classifies(self):
        for source, role in self._SHAPES:
            with self.subTest(source):
                tree = _script(source)
                cache = Ps1ModelCache(tree)
                invocation = _sole_invocation(tree)
                self.assertEqual(cache.commands.world_role(invocation), role)
                self.assertEqual(
                    cache.closed_world.closed_for_the_whole_run, role is WorldRole.NONE)


class TestExtractAliasDefinition(TestBase):

    def test_it_reads_a_set_alias_invocation_into_its_parts(self):
        tree = _script('Set-Alias foo Get-Process')
        invocation = _use(tree, 'Set-Alias')
        self.assertEqual(
            extract_alias_definition(invocation),
            AliasDefinition('foo', 'Get-Process', invocation, False, False, False))

    def test_it_reads_a_new_alias_invocation_as_one_that_throws_if_bound(self):
        tree = _script('New-Alias foo Get-Process')
        invocation = _use(tree, 'New-Alias')
        self.assertEqual(
            extract_alias_definition(invocation),
            AliasDefinition('foo', 'Get-Process', invocation, False, False, True))

    def test_it_returns_none_for_an_invocation_that_is_not_a_definition(self):
        tree = _script('Get-Process')
        self.assertIsNone(extract_alias_definition(_use(tree, 'Get-Process')))

    def test_a_positional_pair_binds_the_name_and_then_the_target(self):
        for source, throws_if_bound in (
            ('Set-Alias zzq Write-Output', False),
            ('sal zzq Write-Output', False),
            ('New-Alias zzq Write-Output', True),
            ('nal zzq Write-Output', True),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _binding(source), ('zzq', 'Write-Output', False, False, throws_if_bound))

    def test_the_name_and_the_value_parameter_bind_in_either_order(self):
        for source in (
            'Set-Alias -Name zzq -Value Write-Output',
            'Set-Alias -Value Write-Output -Name zzq',
            'Set-Alias -Name:zzq -Value:Write-Output',
            'Set-Alias -Value:Write-Output -Name:zzq',
            'Set-Alias -NAME zzq -vAlUe Write-Output',
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), ('zzq', 'Write-Output', False, False, False))

    def test_a_parameter_abbreviation_binds_what_its_full_spelling_binds(self):
        for source in (
            'Set-Alias -Na zzq -Val Write-Output',
            'Set-Alias -Val Write-Output -Na zzq',
            'Set-Alias -N zzq -V Write-Output',
            'Set-Alias -V Write-Output -N zzq',
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), ('zzq', 'Write-Output', False, False, False))

    def test_a_mixed_form_reads_the_parameter_first_and_the_rest_by_position(self):
        for source in (
            'Set-Alias zzq -Value Write-Output',
            'Set-Alias -Name zzq Write-Output',
            'Set-Alias -Value Write-Output zzq',
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), ('zzq', 'Write-Output', False, False, False))

    def test_an_argument_beyond_the_name_and_the_value_is_a_reason_to_refuse(self):
        for source in (
            'Set-Alias zzq Write-Output -PassThru',
            'Set-Alias zzq Write-Output -Scope Global',
            'Set-Alias zzq Write-Output -Force',
            'Set-Alias zzq Write-Output -Option ReadOnly',
            'Set-Alias zzq Write-Output -WhatIf',
            'Set-Alias zzq Write-Output -Description d',
            'Set-Alias zzq Write-Output extra',
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), ('zzq', 'Write-Output', True, False, False))

    def test_a_switch_that_takes_no_argument_binds_the_same_wherever_it_stands(self):
        for source, throws_if_bound in (
            ('Set-Alias -Force zzq Write-Output', False),
            ('Set-Alias zzq -Force Write-Output', False),
            ('Set-Alias zzq Write-Output -Force', False),
            ('Set-Alias -PassThru zzq Write-Output', False),
            ('Set-Alias -WhatIf zzq Write-Output', False),
            ('New-Alias -Force zzq Write-Output', True),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _binding(source), ('zzq', 'Write-Output', True, False, throws_if_bound))
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                Set-Alias -Force gci Write-Output
                gci
            """), 'gci'),
            Denotation(CommandKind.UNKNOWN, None))

    def test_an_option_before_the_name_is_a_refusal_that_still_names_the_alias_and_its_target(self):
        for source in (
            'Set-Alias -Description d zzq Write-Output',
            'Set-Alias -Option ReadOnly zzq Write-Output',
            'Set-Alias -Scope Global zzq Write-Output',
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), ('zzq', 'Write-Output', True, False, False))

    def test_an_option_after_the_name_is_a_refusal_that_still_names_the_target(self):
        self.assertEqual(
            _binding('Set-Alias -Name zzq -Description d Write-Output'),
            ('zzq', 'Write-Output', True, False, False))

    def test_a_switch_cut_to_a_prefix_that_a_common_parameter_shares_takes_no_word(self):
        self.assertEqual(
            _binding('Set-Alias -P zzq Write-Output'),
            ('zzq', 'Write-Output', True, False, False))

    def test_a_wildcard_target_is_noted_wherever_the_target_is_written(self):
        for source, target in (
            ('Set-Alias zzq Get-*', 'Get-*'),
            ('Set-Alias -Name zzq -Value Get-*', 'Get-*'),
            ("Set-Alias -Value 'Get-?' -Name zzq", 'Get-?'),
            ("Set-Alias zzq 'Get-[abc]'", 'Get-[abc]'),
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), ('zzq', target, False, True, False))

    def test_a_target_this_cannot_read_is_a_refusal_that_still_names_the_alias(self):
        for source in (
            'Set-Alias zzq $x',
            'Set-Alias -Name zzq -Value $x',
            'Set-Alias zzq',
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), ('zzq', None, True, False, False))

    def test_a_name_this_cannot_read_is_not_a_definition_at_all(self):
        for source in (
            'Set-Alias $n Write-Output',
            'Set-Alias -Name $n -Value Write-Output',
            'Set-Alias -Value Write-Output',
            'Set-Alias -Name',
            'Set-Alias -Name -Value Write-Output',
            'Set-Alias',
        ):
            with self.subTest(source):
                self.assertIsNone(_binding(source))

    def test_a_scope_qualifier_is_part_of_the_alias_name(self):
        for source, name in (
            ('Set-Alias GLOBAL:Zzq Write-Output', 'global:zzq'),
            ('Set-Alias script:zzq Write-Output', 'script:zzq'),
        ):
            with self.subTest(source):
                self.assertEqual(_binding(source), (name, 'Write-Output', False, False, False))

    def test_a_defining_command_qualified_by_its_module_is_a_definition(self):
        for source, throws_if_bound in (
            ('Microsoft.PowerShell.Utility\\Set-Alias zzq Write-Output', False),
            ("& 'microsoft.powershell.utility\\new-alias' zzq Write-Output", True),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _binding(source), ('zzq', 'Write-Output', False, False, throws_if_bound))

    def test_a_qualifier_that_is_not_the_module_of_a_defining_cmdlet_is_not_read_as_one(self):
        for source in (
            'Microsoft.PowerShell.Core\\Set-Alias zzq Write-Output',
            'Microsoft.PowerShell.Utility\\sal zzq Write-Output',
            'C:\\tools\\Set-Alias zzq Write-Output',
        ):
            with self.subTest(source):
                self.assertIsNone(_binding(source))

    def test_a_command_that_binds_a_name_by_another_route_is_not_a_definition(self):
        for source in (
            'Set-Item alias:zzq Write-Output',
            'Set-Variable zzq Write-Output',
            'Export-Alias x.csv',
        ):
            with self.subTest(source):
                self.assertIsNone(_binding(source))


class TestPs1ImplicitGetPrefix(TestBase):

    def test_a_bare_noun_nothing_else_claims_resolves_to_its_prefixed_name(self):
        for source, name, target in (
            ('alias zzq', 'alias', 'Get-Alias'),
            ('date -Format o', 'date', 'Get-Date'),
            ('location', 'location', 'Get-Location'),
            ('content .\\notes.txt', 'content', 'Get-Content'),
            ('command zzq', 'command', 'Get-Command'),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, name), Denotation(CommandKind.ALIAS, target))

    def test_a_script_function_of_the_bare_name_wins_over_the_retry(self):
        for source, name in (
            (inspect.cleandoc("""
                function alias { 'from-function' }
                alias zzq
            """), 'alias'),
            (inspect.cleandoc("""
                function date { 'from-function' }
                date -Format o
            """), 'date'),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, name), Denotation(CommandKind.FUNCTION, name))

    def test_a_function_of_a_bare_noun_takes_it_from_the_cmdlet_the_retry_would_reach(self):
        for name, prefixed in (
            ('item', 'Get-Item'),
            ('member', 'Get-Member'),
            ('variable', 'Get-Variable'),
            ('childitem', 'Get-ChildItem'),
        ):
            with self.subTest(name):
                self.assertEqual(
                    _denotation(F'{name} env:zzq', name),
                    Denotation(CommandKind.ALIAS, prefixed))
                self.assertEqual(
                    _denotation(inspect.cleandoc(F"""
                        function {name} {{ 'from-function' }}
                        {name} env:zzq
                    """), name),
                    Denotation(CommandKind.FUNCTION, name))

    def test_a_name_the_host_has_no_command_for_is_the_scripts_own_function(self):
        for name in ('gerr', 'fhx'):
            with self.subTest(name):
                self.assertEqual(_denotation(name, name), Denotation(CommandKind.UNKNOWN, None))
                self.assertEqual(
                    _denotation(inspect.cleandoc(F"""
                        function {name} {{ 'from-function' }}
                        {name}
                    """), name),
                    Denotation(CommandKind.FUNCTION, name))

    def test_a_name_that_carries_a_dash_does_not_reach_a_prefixed_function(self):
        for name, prefixed in (('Zq-Frob', 'Get-Zq-Frob'), ('Get-Zqfrob', 'Get-Get-Zqfrob')):
            with self.subTest(name):
                self.assertEqual(_denotation(name, name), Denotation(CommandKind.UNKNOWN, None))
                self.assertEqual(
                    _denotation(inspect.cleandoc(F"""
                        function {prefixed} {{ 'from-function' }}
                        {name}
                    """), name),
                    Denotation(CommandKind.UNKNOWN, None))

    def test_a_script_alias_of_the_bare_name_wins_over_the_retry(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                Set-Alias alias Get-Date
                alias zzq
            """), 'alias'),
            Denotation(CommandKind.ALIAS, 'Get-Date'))

    def test_a_cmdlet_of_the_bare_name_wins_over_the_retry(self):
        self.assertEqual(_denotation('help zzq', 'help'), Denotation(CommandKind.CMDLET, 'help'))

    def test_a_bare_name_the_script_took_over_is_refused_before_the_retry(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                ${function:alias} = $b
                alias zzq
            """), 'alias'),
            Denotation(CommandKind.UNKNOWN, None))

    @wontfix(
        'no obfuscator or script calls a command by its bare noun and further down defines an '
        'alias spelled exactly like that noun'
    )
    def test_a_definition_of_the_bare_noun_below_its_use_leaves_the_retry_answering(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                alias zzq
                Set-Alias alias Get-Date
            """), 'alias'),
            Denotation(CommandKind.ALIAS, 'Get-Alias'),
        )

    @opportunity
    def test_a_definition_of_the_prefixed_name_below_the_bare_noun_leaves_the_retry_answering(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                alias zzq
                Set-Alias Get-Alias Get-Date
            """), 'alias'),
            Denotation(CommandKind.ALIAS, 'Get-Alias'),
        )

    def test_the_prefixed_name_is_answered_even_where_a_function_claims_it(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                function Get-Alias { 'from-function' }
                alias zzq
            """), 'alias'),
            Denotation(CommandKind.ALIAS, 'Get-Alias'))

    def test_a_noun_whose_prefixed_name_is_aliased_is_refused_and_implicates_the_alias(self):
        for source, name, target in (
            (inspect.cleandoc("""
                Set-Alias Get-Alias Get-Date
                alias zzq
            """), 'alias', 'Get-Date'),
            (inspect.cleandoc("""
                Set-Alias Get-Alias Get-*
                alias zzq
            """), 'alias', 'Get-*'),
            (inspect.cleandoc("""
                Set-Alias Get-Process Get-Date
                process -Name x
            """), 'process', 'Get-Date'),
            (inspect.cleandoc("""
                Set-Alias Get-Location Get-Date
                location
            """), 'location', 'Get-Date'),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, name), Denotation(CommandKind.UNKNOWN, None))
                self.assertEqual(
                    _implicated(source, name), frozenset({(F'get-{name}', target)}))
                self.assertEqual(_world_role(source, name), WorldRole.UNKNOWN)

    def test_a_prefixed_name_the_script_took_over_is_refused_with_nothing_to_implicate(self):
        source = inspect.cleandoc("""
            ${function:Get-Alias} = $b
            alias zzq
        """)
        self.assertEqual(_denotation(source, 'alias'), Denotation(CommandKind.UNKNOWN, None))
        self.assertEqual(_implicated(source, 'alias'), frozenset())
        self.assertEqual(_world_role(source, 'alias'), WorldRole.UNKNOWN)

    def test_a_prefixed_name_the_host_itself_aliases_is_refused_with_nothing_to_implicate(self):
        for source in ('language', 'vmcheckpoint'):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, source), Denotation(CommandKind.UNKNOWN, None))
                self.assertEqual(_implicated(source, source), frozenset())
                self.assertEqual(_world_role(source, source), WorldRole.UNKNOWN)

    def test_a_bare_noun_no_prefixed_command_answers_is_unknown(self):
        self.assertEqual(_denotation('zzq', 'zzq'), Denotation(CommandKind.UNKNOWN, None))


class TestPs1NewAliasThrowsIfBound(TestBase):

    def test_a_single_new_alias_definition_still_resolves(self):
        for source in (inspect.cleandoc("""
            New-Alias zzq Write-Output
            zzq
        """), inspect.cleandoc("""
            nal zzq Write-Output
            zzq
        """)):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, 'zzq'), Denotation(CommandKind.ALIAS, 'Write-Output'))

    def test_a_new_alias_among_several_definitions_of_the_name_is_refused(self):
        for source in (
            inspect.cleandoc("""
                New-Alias zzq Write-Output
                New-Alias zzq Write-Host
                zzq
            """),
            inspect.cleandoc("""
                New-Alias zzq Write-Output
                nal zzq Write-Host
                zzq
            """),
            inspect.cleandoc("""
                Set-Alias zzq Write-Output
                New-Alias zzq Write-Host
                zzq
            """),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, 'zzq'), Denotation(CommandKind.UNKNOWN, None))
                self.assertEqual(
                    _implicated(source, 'zzq'),
                    frozenset({('zzq', 'Write-Output'), ('zzq', 'Write-Host')}))

    def test_a_definition_out_of_the_uses_reach_still_counts_as_another_definition(self):
        source = inspect.cleandoc("""
            function f { New-Alias zzq Write-Host }
            New-Alias zzq Write-Output
            zzq
        """)
        self.assertEqual(_denotation(source, 'zzq'), Denotation(CommandKind.UNKNOWN, None))

    def test_a_set_alias_reaching_the_use_rebinds_over_an_earlier_new_alias(self):
        source = inspect.cleandoc("""
            New-Alias zzq Write-Output
            Set-Alias zzq Write-Host
            zzq
        """)
        self.assertEqual(_denotation(source, 'zzq'), Denotation(CommandKind.ALIAS, 'Write-Host'))
        self.assertEqual(_implicated(source, 'zzq'), frozenset({('zzq', 'Write-Host')}))

    def test_a_new_alias_of_another_name_leaves_the_first_one_resolving(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                New-Alias a Write-Output
                New-Alias b Write-Host
                a
            """), 'a'),
            Denotation(CommandKind.ALIAS, 'Write-Output'))


class TestPs1ImplicatedDefinitions(TestBase):

    def test_a_name_that_resolves_without_a_script_definition_implicates_none(self):
        for source, name in (
            ('gci', 'gci'),
            ('echo', 'echo'),
            ('Get-Process', 'Get-Process'),
            (inspect.cleandoc("""
                Set-Alias zzq Write-Output
                zzq
            """), 'Set-Alias'),
        ):
            with self.subTest(source):
                self.assertEqual(_implicated(source, name), frozenset())

    def test_the_definition_a_use_resolves_through_is_the_statement_that_defines_it(self):
        tree = _script(inspect.cleandoc("""
            Set-Alias zzq Write-Output
            zzq
        """))
        model = Ps1ModelCache(tree).commands
        implicated, = model.implicated_definitions(_use(tree, 'zzq'))
        self.assertIs(implicated.node, _use(tree, 'Set-Alias'))

    def test_every_hop_of_an_alias_chain_is_implicated(self):
        self.assertEqual(
            _implicated(inspect.cleandoc("""
                Set-Alias a b
                Set-Alias b Write-Output
                a
            """), 'a'),
            frozenset({('a', 'b'), ('b', 'Write-Output')}))

    def test_a_definition_the_resolution_refused_because_of_is_implicated(self):
        for source, name, expected in (
            (inspect.cleandoc("""
                Set-Alias gci Write-Output
                gci
            """), 'gci', ('gci', 'Write-Output')),
            (inspect.cleandoc("""
                Set-Alias zzq $x
                zzq
            """), 'zzq', ('zzq', None)),
        ):
            with self.subTest(source):
                self.assertEqual(_denotation(source, name), Denotation(CommandKind.UNKNOWN, None))
                self.assertEqual(_implicated(source, name), frozenset({expected}))

    def test_a_definition_carrying_force_or_an_option_is_implicated_by_the_use_below_it(self):
        for source in (
            inspect.cleandoc("""
                Set-Alias zzq Write-Output -Force
                zzq
            """),
            inspect.cleandoc("""
                Set-Alias zzq Write-Output -Option ReadOnly
                zzq
            """),
        ):
            with self.subTest(source):
                self.assertEqual(_implicated(source, 'zzq'), frozenset({('zzq', 'Write-Output')}))

    def test_a_definition_that_leaves_the_name_denoting_nothing_is_implicated(self):
        for source, name, expected in (
            (inspect.cleandoc("""
                Set-Alias zzq Get-*
                zzq
            """), 'zzq', frozenset({('zzq', 'Get-*')})),
            (inspect.cleandoc("""
                Set-Alias a b
                Set-Alias b a
                a
            """), 'a', frozenset({('a', 'b'), ('b', 'a')})),
        ):
            with self.subTest(source):
                self.assertEqual(_denotation(source, name), Denotation(CommandKind.NOTHING, None))
                self.assertEqual(_implicated(source, name), expected)

    def test_a_definition_that_does_not_reach_the_use_is_implicated_by_it(self):
        for source in (
            inspect.cleandoc("""
                zzq
                Set-Alias zzq Write-Output
            """),
            inspect.cleandoc("""
                function f { Set-Alias zzq Write-Output }
                zzq
            """),
        ):
            with self.subTest(source):
                self.assertEqual(_denotation(source, 'zzq'), Denotation(CommandKind.NOTHING, None))
                self.assertEqual(_implicated(source, 'zzq'), frozenset({('zzq', 'Write-Output')}))

    def test_a_use_no_definition_reaches_implicates_every_definition_of_its_name(self):
        self.assertEqual(
            _implicated(inspect.cleandoc("""
                zzq
                Set-Alias zzq Write-Output
                Set-Alias zzq Get-Date
            """), 'zzq'),
            frozenset({('zzq', 'Write-Output'), ('zzq', 'Get-Date')}))

    def test_a_definition_overwritten_before_the_only_use_is_implicated_by_nobody(self):
        self.assertEqual(
            _implicated(inspect.cleandoc("""
                Set-Alias zzq Get-Date
                Set-Alias zzq Write-Output
                zzq
            """), 'zzq'),
            frozenset({('zzq', 'Write-Output')}))


class TestPs1EveryAliasDefinition(TestBase):

    _REBOUND = inspect.cleandoc("""
        Set-Alias a X
        Set-Alias b Y
        Set-Alias a Z
    """)

    def test_it_reports_every_definition_the_script_writes_wherever_it_sits(self):
        source = inspect.cleandoc("""
            Set-Alias a X
            function f { Set-Alias b Y }
            @(1) | ForEach-Object { Set-Alias c Z }
        """)
        self.assertEqual(
            _every_definition(source),
            (('a', 'X'), ('b', 'Y'), ('c', 'Z')))

    def test_it_reports_a_definition_under_every_spelling_that_writes_one(self):
        self.assertEqual(
            _every_definition(inspect.cleandoc("""
                Set-Alias a X
                sal b Y
                New-Alias c Z
                nal d W
            """)),
            (('a', 'X'), ('b', 'Y'), ('c', 'Z'), ('d', 'W')))

    def test_the_definitions_of_one_name_come_in_source_order(self):
        self.assertEqual(_definitions_for(self._REBOUND, 'a'), (('a', 'X'), ('a', 'Z')))
        self.assertEqual(_definitions_for(self._REBOUND, 'b'), (('b', 'Y'),))

    def test_every_definition_is_grouped_by_name_and_in_source_order_within_a_group(self):
        self.assertEqual(
            _every_definition(self._REBOUND),
            (('a', 'X'), ('a', 'Z'), ('b', 'Y')))

    def test_a_definition_the_model_will_not_act_on_is_still_one_it_reports(self):
        for source, expected in (
            ('Set-Alias zzq Write-Output -Force', ('zzq', 'Write-Output')),
            ('Set-Alias zzq Get-*', ('zzq', 'Get-*')),
            ('Set-Alias zzq $x', ('zzq', None)),
        ):
            with self.subTest(source):
                self.assertEqual(_every_definition(source), (expected,))

    def test_a_definition_this_could_not_read_is_absent(self):
        self.assertEqual(_every_definition('Set-Alias $n Write-Output'), ())

    def test_a_defining_command_reached_under_the_scripts_own_alias_is_absent(self):
        self.assertEqual(
            _every_definition(inspect.cleandoc("""
                Set-Alias sa Set-Alias
                sa zzq Write-Output
            """)),
            (('sa', 'Set-Alias'),))

    def test_a_name_no_definition_writes_has_no_definitions(self):
        self.assertEqual(_definitions_for(self._REBOUND, 'zzq'), ())


class TestPs1BindingOnlyDefinition(TestBase):

    def test_a_plain_set_alias_does_nothing_but_bind_its_name(self):
        for source in (
            'Set-Alias zzq Write-Output',
            'set-alias zzq Write-Output',
            'SET-ALIAS zzq Write-Output',
            'Set-Alias -Name zzq -Value Write-Output',
            'Set-Alias -Value Write-Output -Name zzq',
        ):
            with self.subTest(source):
                self.assertTrue(_binding_only(source))

    def test_the_defining_command_is_the_one_the_model_resolves_it_to(self):
        self.assertTrue(_binding_only('sal zzq Write-Output'))

    def test_a_definition_that_runs_a_script_function_of_the_name_is_not_a_binding(self):
        for source in (
            inspect.cleandoc("""
                function Set-Alias { Write-Host 1 }
                Set-Alias zzq Write-Output
            """),
            inspect.cleandoc("""
                function set-alias { 1 }
                Set-Alias zzq Write-Output
            """),
            inspect.cleandoc("""
                function global:Set-Alias { 1 }
                Set-Alias zzq Write-Output
            """),
            inspect.cleandoc("""
                filter Set-Alias { 1 }
                Set-Alias zzq Write-Output
            """),
        ):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, 'Set-Alias'),
                    Denotation(CommandKind.FUNCTION, 'Set-Alias'))
                self.assertFalse(_binding_only(source))

    def test_a_function_a_default_alias_shadows_leaves_the_binding_alone(self):
        source = inspect.cleandoc("""
            function sal { 1 }
            sal zzq Write-Output
        """)
        self.assertEqual(_denotation(source, 'sal'), Denotation(CommandKind.ALIAS, 'Set-Alias'))
        self.assertTrue(_binding_only(source))

    @opportunity
    def test_a_new_alias_of_a_fresh_name_does_nothing_but_bind_it(self):
        for source in ('New-Alias zzq Write-Output', 'nal zzq Write-Output'):
            with self.subTest(source):
                self.assertTrue(_binding_only(source))

    def test_a_new_alias_of_a_name_the_host_already_binds_is_more_than_a_binding(self):
        for source in ('New-Alias gci Write-Output', 'nal gci Write-Output'):
            with self.subTest(source):
                self.assertFalse(_binding_only(source))

    @opportunity
    def test_a_forced_set_alias_of_a_fresh_name_does_nothing_but_bind_it(self):
        for source in ('Set-Alias zzq Write-Output -Force', 'Set-Alias -Force zzq Write-Output'):
            with self.subTest(source):
                self.assertTrue(_binding_only(source))

    def test_a_name_the_host_already_binds_is_more_than_a_binding(self):
        for source in (
            'Set-Alias gci Write-Output',
            'Set-Alias echo Get-Date',
            'Set-Alias ls Get-Date',
            'Set-Alias iex Get-Date',
            'Set-Alias where Get-Date',
            'Set-Alias sal Get-Date',
        ):
            with self.subTest(source):
                self.assertFalse(_binding_only(source))

    def test_a_bare_noun_the_implicit_retry_reaches_is_not_a_name_the_host_binds(self):
        for source in ('Set-Alias alias Get-Date', 'Set-Alias process Get-Date'):
            with self.subTest(source):
                self.assertTrue(_binding_only(source))

    def test_a_wildcard_target_is_more_than_a_binding(self):
        self.assertFalse(_binding_only('Set-Alias zzq Get-*'))

    def test_a_scope_qualified_name_is_more_than_a_binding(self):
        for source in ('Set-Alias global:zzq Write-Output', 'Set-Alias script:zzq Write-Output'):
            with self.subTest(source):
                self.assertFalse(_binding_only(source))

    def test_an_argument_beside_the_name_and_value_other_than_force_is_more_than_a_binding(self):
        for source in (
            'Set-Alias zzq Write-Output -PassThru',
            'Set-Alias zzq Write-Output -Scope Global',
            'Set-Alias zzq Write-Output -Option ReadOnly',
            'Set-Alias zzq Write-Output -WhatIf',
            'Set-Alias zzq Write-Output extra',
        ):
            with self.subTest(source):
                self.assertFalse(_binding_only(source))

    def test_a_target_this_cannot_read_is_more_than_a_binding(self):
        self.assertFalse(_binding_only('Set-Alias zzq $x'))

    def test_a_definition_whose_own_command_the_script_took_over_is_more_than_a_binding(self):
        self.assertFalse(_binding_only(inspect.cleandoc("""
            ${function:Set-Alias} = $b
            Set-Alias zzq Write-Output
        """)))


class TestPs1IntrospectedNames(TestBase):

    def test_a_reader_given_a_literal_name_reports_that_name(self):
        for source in (
            'Get-Alias zzq',
            'Get-Alias -Name zzq',
            'Get-Alias -Name:zzq',
            'gal zzq',
            'Get-Command zzq',
            'Get-Help zzq',
        ):
            with self.subTest(source):
                self.assertEqual(_introspected(source), frozenset({'zzq'}))

    def test_the_bare_noun_that_reaches_the_alias_reader_is_a_reader(self):
        for source in ('alias zzq', inspect.cleandoc("""
            function Get-Alias { 'x' }
            alias zzq
        """)):
            with self.subTest(source):
                self.assertEqual(_introspected(source), frozenset({'zzq'}))

    def test_a_bare_noun_the_script_claimed_itself_is_not_a_reader(self):
        for source in (
            inspect.cleandoc("""
                function alias { 'x' }
                alias zzq
            """),
            inspect.cleandoc("""
                Set-Alias alias Get-Date
                alias zzq
            """),
        ):
            with self.subTest(source):
                self.assertEqual(_introspected(source), frozenset())

    def test_a_reader_reached_through_the_scripts_own_alias_is_recognized(self):
        self.assertEqual(_introspected(inspect.cleandoc("""
            Set-Alias g Get-Alias
            g zzq
        """)), frozenset({'zzq'}))

    def test_the_alias_variable_namespace_is_a_read_of_the_name(self):
        for source in ('${alias:zzq}', '$alias:zzq', '$alias:ZZQ'):
            with self.subTest(source):
                self.assertEqual(_introspected(source), frozenset({'zzq'}))

    def test_every_name_the_script_reads_is_reported(self):
        self.assertEqual(
            _introspected(inspect.cleandoc("""
                Get-Alias a
                Get-Command b
                ${alias:c}
            """)),
            frozenset({'a', 'b', 'c'}))

    def test_a_reader_given_more_than_one_name_reports_every_one_of_them(self):
        self.assertEqual(_introspected('Get-Alias ls zzq'), frozenset({'ls', 'zzq'}))
        self.assertEqual(_introspected('Get-Command a b'), frozenset({'a', 'b'}))

    def test_a_reader_whose_names_this_cannot_list_stands_for_every_name(self):
        for source in (
            'Get-Alias $n',
            'Get-Alias -Name $n',
            'Get-Alias',
            'alias',
            'Get-Alias Get-*',
            'Get-Alias -Definition Write-Output',
            'Get-Alias -Scope Global',
            'Get-Command -CommandType Alias',
            'Export-Alias out.csv',
            'Trace-Command -Name x -Expression { 1 }',
        ):
            with self.subTest(source):
                self.assertIsNone(_introspected(source))

    @backlog
    def test_a_command_whose_name_this_cannot_read_stands_for_every_name(self):
        self.assertIsNone(_introspected('& $f'))

    def test_a_script_that_names_no_alias_reports_the_empty_set(self):
        for source in ('$x = 1', 'Get-Process', inspect.cleandoc("""
            Set-Alias zzq Write-Output
            zzq 1
        """)):
            with self.subTest(source):
                self.assertEqual(_introspected(source), frozenset())

    def test_a_command_this_cannot_identify_is_not_read_as_a_reader(self):
        self.assertEqual(_introspected('Some-Unknown-Command zzq'), frozenset())


class TestPs1AnAliasReboundManyTimes(TestBase):

    @staticmethod
    def _rebinds(count: int) -> Ps1Script:
        lines = []
        for index in range(count):
            lines.append(F"Set-Alias zzq Write-{'Host' if index % 2 else 'Output'}")
            lines.append(F'zzq {index}')
        return _script('\n'.join(lines))

    def test_each_use_denotes_the_binding_just_above_it(self):
        tree = self._rebinds(3)
        commands = Ps1ModelCache(tree).commands
        uses = [
            node for node in tree.walk()
            if isinstance(node, Ps1CommandInvocation) and get_command_name(node) == 'zzq'
        ]
        self.assertEqual([commands.denotation(use) for use in uses], [
            Denotation(CommandKind.ALIAS, 'Write-Output'),
            Denotation(CommandKind.ALIAS, 'Write-Host'),
            Denotation(CommandKind.ALIAS, 'Write-Output'),
        ])

    def test_building_the_model_costs_work_linear_in_the_number_of_rebinds(self):
        def work(count: int) -> int:
            cache = Ps1ModelCache(self._rebinds(count))
            cache.control_flow
            cache.dominance
            cache.blocks
            cache.call_graph
            cache.closed_world
            return lines_executed(lambda: cache.commands)

        self.assertWorkGrowsLinearly(work, 100)


class TestPs1UnreadAliasBindings(TestBase):

    _REBINDINGS = (
        inspect.cleandoc("""
            Set-Alias sx Set-Alias
            sx zzq Get-Date
        """),
        'Set-Alias $n Get-Date',
        '& $c zzq Get-Date',
        'Set-Item alias:zzq Get-Date',
        'Remove-Item alias:zzq',
        "$alias:zzq = 'Get-Date'",
    )

    @staticmethod
    def _rebound_then_used(rebinding: str) -> str:
        return F'Set-Alias zzq Write-Output\n{rebinding}\nzzq'

    @staticmethod
    def _used_then_rebound(rebinding: str) -> str:
        return F'Set-Alias zzq Write-Output\nzzq\n{rebinding}'

    def test_a_use_below_a_binding_this_could_not_read_denotes_no_known_command(self):
        for rebinding in self._REBINDINGS:
            with self.subTest(rebinding):
                self.assertEqual(
                    _denotation(self._rebound_then_used(rebinding), 'zzq'),
                    Denotation(CommandKind.UNKNOWN, None))

    def test_a_use_above_such_a_binding_denotes_what_the_definition_above_it_wrote(self):
        for rebinding in self._REBINDINGS:
            with self.subTest(rebinding):
                self.assertEqual(
                    _denotation(self._used_then_rebound(rebinding), 'zzq'),
                    Denotation(CommandKind.ALIAS, 'Write-Output'))

    def test_a_definition_this_read_below_such_a_binding_answers_a_use_below_both(self):
        self.assertEqual(
            _denotation(inspect.cleandoc("""
                $alias:zzq = 'Get-Date'
                Set-Alias zzq Write-Output
                zzq
            """), 'zzq'),
            Denotation(CommandKind.ALIAS, 'Write-Output'))

    def test_a_script_whose_every_binding_this_read_reports_none_unread(self):
        for source in (
            inspect.cleandoc("""
                Set-Alias zzq Write-Output
                zzq
            """),
            inspect.cleandoc("""
                Set-Alias a X
                Set-Alias b Y
                a
                b
            """),
            inspect.cleandoc("""
                Set-Alias zzq Get-*
                zzq
            """),
            inspect.cleandoc("""
                Set-Alias a b
                Set-Alias b a
                a
            """),
            inspect.cleandoc("""
                New-Alias zzq Write-Output
                zzq
            """),
            'Get-Alias zzq',
            'Export-Alias out.csv',
            'Get-ChildItem -Recurse',
        ):
            with self.subTest(source):
                self.assertEqual(_unread_bindings(source), ())

    def test_each_rebinding_this_could_not_read_is_reported_as_exactly_one(self):
        for rebinding in self._REBINDINGS:
            with self.subTest(rebinding):
                self.assertEqual(len(_unread_bindings(self._rebound_then_used(rebinding))), 1)

    def test_a_command_this_could_not_read_is_reported_as_the_invocation_it_is(self):
        tree = _script(inspect.cleandoc("""
            Set-Alias zzq Write-Output
            Set-Item alias:zzq Get-Date
            zzq
        """))
        node, = Ps1ModelCache(tree).commands.unread_alias_bindings()
        self.assertIs(node, _use(tree, 'Set-Item'))

    def test_a_namespace_write_this_could_not_read_is_reported_as_the_assignment_it_is(self):
        tree = _script(inspect.cleandoc("""
            Set-Alias zzq Write-Output
            $alias:zzq = 'Get-Date'
            zzq
        """))
        node, = Ps1ModelCache(tree).commands.unread_alias_bindings()
        assignment, = (
            child for child in tree.walk() if isinstance(child, Ps1AssignmentExpression))
        self.assertIs(node, assignment)

    def test_an_alias_table_command_that_is_no_definition_this_reads_is_an_unread_binding(self):
        for source in ('Remove-Alias zzq', 'Import-Alias .\\a.csv'):
            with self.subTest(source):
                self.assertEqual(len(_unread_bindings(source)), 1)

    def test_such_a_binding_reaches_a_use_below_it_and_no_use_above_it(self):
        for rebinding in self._REBINDINGS:
            with self.subTest(rebinding):
                self.assertEqual(
                    len(_unread_bindings_reaching(self._rebound_then_used(rebinding), 'zzq')), 1)
                self.assertEqual(
                    _unread_bindings_reaching(self._used_then_rebound(rebinding), 'zzq'), ())

    def test_a_use_in_a_script_this_read_whole_is_reached_by_no_such_binding(self):
        for source, name in (
            (inspect.cleandoc("""
                Set-Alias zzq Write-Output
                zzq
            """), 'zzq'),
            (inspect.cleandoc("""
                Set-Alias zzq Get-*
                zzq
            """), 'zzq'),
            (inspect.cleandoc("""
                New-Alias zzq Write-Output
                zzq
            """), 'zzq'),
            ('Get-ChildItem -Recurse', 'Get-ChildItem'),
        ):
            with self.subTest(source):
                self.assertEqual(_unread_bindings_reaching(source, name), ())

    def test_such_a_binding_is_reported_where_nothing_uses_the_name_it_spells(self):
        for rebinding in self._REBINDINGS:
            with self.subTest(rebinding):
                source = F'Set-Alias zzq Write-Output\n{rebinding}\nGet-ChildItem'
                self.assertEqual(len(_unread_bindings(source)), 1)

    def test_a_name_the_script_never_binds_is_computed_while_the_report_says_it_may_not_be(self):
        below = inspect.cleandoc("""
            Set-Alias zzq Write-Output
            Set-Alias $n Get-Date
            Get-ChildItem
        """)
        above = inspect.cleandoc("""
            Set-Alias zzq Write-Output
            Get-ChildItem
            Set-Alias $n Get-Date
        """)
        for source in (below, above):
            with self.subTest(source):
                self.assertEqual(
                    _denotation(source, 'Get-ChildItem'),
                    Denotation(CommandKind.CMDLET, 'Get-ChildItem'))
        self.assertEqual(len(_unread_bindings_reaching(below, 'Get-ChildItem')), 1)
        self.assertEqual(_unread_bindings_reaching(above, 'Get-ChildItem'), ())

    def test_a_binding_this_could_not_read_is_reported_wherever_the_use_it_reaches_stands(self):
        source = inspect.cleandoc("""
            Set-Alias zzq Write-Output
            $alias:zzq = 'Get-Date'
            @(1) | ForEach-Object { zzq }
        """)
        self.assertEqual(len(_unread_bindings_reaching(source, 'zzq')), 1)
        self.assertEqual(_denotation(source, 'zzq'), Denotation(CommandKind.UNKNOWN, None))


class TestPs1ADefiningStatementThatRunsAScriptFunction(TestBase):

    _SOURCE = inspect.cleandoc("""
        function Set-Alias { 'ran' }
        Set-Alias zzq Write-Output
        zzq
    """)

    def test_the_statement_denotes_the_script_function_it_runs(self):
        self.assertEqual(
            _denotation(self._SOURCE, 'Set-Alias'), Denotation(CommandKind.FUNCTION, 'Set-Alias'))

    def test_the_statement_is_still_reported_as_a_definition_of_the_name_it_spells(self):
        self.assertEqual(_every_definition(self._SOURCE), (('zzq', 'Write-Output'),))

    def test_the_statement_is_a_binding_this_could_not_read(self):
        self.assertEqual(len(_unread_bindings(self._SOURCE)), 1)
        self.assertEqual(len(_unread_bindings_reaching(self._SOURCE, 'zzq')), 1)

    def test_the_use_below_it_denotes_no_known_command(self):
        self.assertEqual(_denotation(self._SOURCE, 'zzq'), Denotation(CommandKind.UNKNOWN, None))


class TestPs1ReadsCommandSuccess(TestBase):

    def test_a_read_of_the_success_variable_is_seen_wherever_it_stands(self):
        for source in (
            '$?',
            'if ($?) { 1 }',
            '$x = $?',
            '"$?"',
            'function f { $? }',
            '@(1) | ForEach-Object { $? }',
        ):
            with self.subTest(source):
                self.assertTrue(_reads_success(source))

    def test_a_script_that_never_reads_it_says_so(self):
        for source in ('$x = 1', 'Get-Process', inspect.cleandoc("""
            Set-Alias zzq Write-Output
            zzq 1
        """), "'$?'"):
            with self.subTest(source):
                self.assertFalse(_reads_success(source))


class TestPs1CommandModelCache(TestBase):

    def test_the_command_model_is_memoized_while_the_tree_is_unchanged(self):
        cache = Ps1ModelCache(_script(inspect.cleandoc("""
            Set-Alias foo Get-Process
            foo
        """)))
        first = cache.commands
        self.assertIs(cache.commands, first)

    def test_mutating_the_cached_tree_rebuilds_the_command_model(self):
        tree = _script(inspect.cleandoc("""
            Set-Alias foo Get-Process
            foo
        """))
        cache = Ps1ModelCache(tree)
        first = cache.commands
        _remove_from_parent(tree.body[0])
        self.assertIsNot(cache.commands, first)

    def test_a_denotation_is_memoized_while_the_tree_is_unchanged(self):
        tree = _script('gci')
        model = Ps1ModelCache(tree).commands
        invocation = _use(tree, 'gci')
        self.assertIs(model.denotation(invocation), model.denotation(invocation))

    def test_a_world_role_is_answered_from_the_tree_as_it_now_stands(self):
        tree = _script(inspect.cleandoc("""
            Set-Alias e iex
            e $payload
        """))
        cache = Ps1ModelCache(tree)
        use = _use(tree, 'e')
        self.assertEqual(cache.commands.world_role(use), WorldRole.LEAK)
        _remove_from_parent(tree.body[0])
        self.assertEqual(cache.commands.world_role(use), WorldRole.NONE)


class TestPs1CommandModelDirectBuild(TestBase):

    def test_the_direct_build_resolves_a_function_from_the_functions_set(self):
        tree = _script(inspect.cleandoc("""
            function Get-Content { 'x' }
            Get-Content
        """))
        control_flow = build_control_flow_model(tree)
        dominance = build_dominance(control_flow)
        blocks = build_block_model(tree)
        model = build_command_model(
            tree, control_flow, dominance, blocks, frozenset({'get-content'}), frozenset({'get-content'}))
        self.assertEqual(
            model.denotation(_use(tree, 'Get-Content')),
            Denotation(CommandKind.FUNCTION, 'Get-Content'))


class TestPs1AliasResolutionReadsAResumingTrapAsAnyOtherStatement(TestPs1):

    @staticmethod
    def _below_the_binder(prefix: str) -> Denotation:
        source = (
            F'{prefix}Copy-Item a b\n'
            'Set-Alias Copy-Item Write-Output\n'
            'Copy-Item c d'
        )
        tree = _script(source)
        use = [
            node for node in tree.walk_in_order()
            if isinstance(node, Ps1CommandInvocation)
            and get_command_name(node) == 'Copy-Item'
        ][-1]
        return Ps1ModelCache(tree).commands.denotation(use)

    def test_a_call_below_a_binder_resolves_where_no_handler_resumes(self):
        for prefix in ['', 'trap { break }\n', 'while ($c) { }\n']:
            with self.subTest(prefix or 'no prefix'):
                self.assertEqual(
                    self._below_the_binder(prefix),
                    Denotation(CommandKind.ALIAS, 'Write-Output'))

    def test_a_call_below_a_binder_resolves_under_a_resuming_trap_too(self):
        self.assertEqual(
            self._below_the_binder('trap { continue }\n'),
            Denotation(CommandKind.ALIAS, 'Write-Output'))

    _TRAPPED = "trap { Write-Host 'e'; continue }; [int]'a'; Set-Alias c Write-Output; c 'hi'"

    def test_the_deobfuscator_resolves_the_call_where_the_resuming_trap_survives(self):
        self._assertDeobfuscatesToOneOf(
            self._TRAPPED,
            """
                trap {
                  Write-Host 'e'
                  continue
                }
                [int]'a'
                Set-Alias c Write-Output
                Write-Output 'hi'
            """,
            """
                trap {
                  Write-Host 'e'
                  continue
                }
                [int]'a'
                Write-Output 'hi'
            """,
        )

    @opportunity
    def test_the_deobfuscator_resolves_the_call_under_an_acting_trap_and_drops_its_definition(self):
        self.assertEqual(self._deobfuscate(self._TRAPPED), inspect.cleandoc("""
            trap {
              Write-Host 'e'
              continue
            }
            [int]'a'
            Write-Output 'hi'
        """))


class TestPs1AProcessBlockRerunsAndTheGraphDoesNotSaySo(TestBase):

    _BELOW = (
        'trap { continue }; Copy-Item a b; '
        'Set-Alias mk Set-Alias -Force; mk Copy-Item Write-Output')

    @staticmethod
    def _first_use(source: str, name: str) -> tuple[Ps1CommandModel, Ps1CommandInvocation]:
        tree = _script(source)
        use = [
            node for node in tree.walk_in_order()
            if isinstance(node, Ps1CommandInvocation) and get_command_name(node) == name
        ][0]
        return Ps1ModelCache(tree).commands, use

    def test_a_binder_written_below_a_use_at_the_root_does_not_reach_it(self):
        model, use = self._first_use(self._BELOW, 'Copy-Item')
        self.assertEqual(model.unread_alias_bindings_reaching(use), ())

    def test_a_binder_written_below_a_use_in_a_process_block_reaches_it(self):
        model, use = self._first_use(
            F'process {{ {self._BELOW} }}', 'Copy-Item')
        self.assertEqual(len(model.unread_alias_bindings_reaching(use)), 1)

    def test_a_definition_below_a_use_in_a_process_block_refuses_the_use(self):
        model, use = self._first_use("process { c 'hi'; Set-Alias c Write-Output }", 'c')
        self.assertEqual(model.denotation(use), Denotation(CommandKind.UNKNOWN, None))

    def test_a_binder_written_in_a_resuming_trap_body_reaches_the_block_it_resumes_into(self):
        model, use = self._first_use(inspect.cleandoc("""
            Set-Alias mk Set-Alias -Force
            trap { mk Copy-Item Write-Output; continue }
            [int]'a'
            Copy-Item a b
        """), 'Copy-Item')
        self.assertEqual(len(model.unread_alias_bindings_reaching(use)), 1)

    def test_a_rebinding_below_a_use_in_a_process_block_refuses_the_definition_above_it(self):
        model, use = self._first_use(inspect.cleandoc("""
            begin { Set-Alias c Write-Host }
            process { c 'hi'; Set-Alias c Write-Output }
        """), 'c')
        self.assertEqual(model.denotation(use), Denotation(CommandKind.UNKNOWN, None))

    def test_a_definition_and_its_use_both_outside_the_process_block_still_resolve(self):
        model, use = self._first_use(inspect.cleandoc("""
            begin { Set-Alias c Write-Host; c 'hi' }
            process { 'x' }
        """), 'c')
        self.assertEqual(model.denotation(use), Denotation(CommandKind.ALIAS, 'Write-Host'))


class TestPs1AnAliasDefinitionResolvesOnlyWhereItCertainlyCompleted(TestBase):

    @staticmethod
    def _denote_c(source: str) -> Denotation:
        tree = _script(source)
        use = [
            node for node in tree.walk_in_order()
            if isinstance(node, Ps1CommandInvocation) and get_command_name(node) == 'c'
        ][-1]
        return Ps1ModelCache(tree).commands.denotation(use)

    _RESOLVED = Denotation(CommandKind.ALIAS, 'Write-Output')
    _REFUSED = Denotation(CommandKind.UNKNOWN, None)

    _SHAPES = {
        "Set-Alias c Write-Output; c 'hi'": _RESOLVED,
        "trap { continue }; Set-Alias c Write-Output; c 'hi'": _RESOLVED,
        "trap { break }; Set-Alias c Write-Output; c 'hi'": _RESOLVED,
        "try { Set-Alias c Write-Output } catch { }; c 'hi'": _RESOLVED,
        "sal c Write-Output; c 'hi'": _RESOLVED,
        "trap { continue }; sal c Write-Output; c 'hi'": _RESOLVED,
        "New-Alias c Write-Output; c 'hi'": _RESOLVED,
        "trap { continue }; $x = \"$(1/0)$(Set-Alias c Write-Output)\"; c 'hi'": _REFUSED,
        "trap { continue }; $x = @((1/0), (Set-Alias c Write-Output)); c 'hi'": _REFUSED,
        "trap { continue }; Get-Item nope | Set-Alias c Write-Output; c 'hi'": _REFUSED,
    }

    def test_each_shape_resolves_only_where_its_definition_certainly_completed(self):
        self.assertEqual(
            {source: self._denote_c(source) for source in self._SHAPES},
            dict(self._SHAPES),
        )

    @opportunity
    def test_a_fresh_alias_under_a_resuming_trap_resolves_for_every_binding_and_preference(self):
        for source in (
            "trap { continue }; New-Alias c Write-Output; c 'hi'",
            "trap { continue }; Set-Alias c Write-Output -Force; c 'hi'",
            "trap { continue }; Set-Alias c Write-Output -ErrorAction Stop; c 'hi'",
            "$ErrorActionPreference = 'Stop'; trap { continue }; Set-Alias c Write-Output; c 'hi'",
            "New-Variable ErrorActionPreference Stop -Force; trap { continue }; "
            "Set-Alias c Write-Output; c 'hi'",
            "$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'; trap { continue }; "
            "Set-Alias c Write-Output; c 'hi'",
            "Set-Item Variable:ErrorActionPreference Stop; trap { continue }; "
            "Set-Alias c Write-Output; c 'hi'",
            "Invoke-Expression '$ErrorActionPreference = \"Stop\"'; trap { continue }; "
            "Set-Alias c Write-Output; c 'hi'",
            "$ErrorActionPreference = 'Continue'; trap { continue }; "
            "Set-Alias c Write-Output; c 'hi'",
        ):
            with self.subTest(source):
                self.assertEqual(self._denote_c(source), self._RESOLVED)


class TestPs1ResolvingAnAliasUnderAResumingTrapCanChangeBehaviour(TestPs1):

    _INPUT = (
        "$ErrorActionPreference = 'Stop'; trap { continue }; "
        "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; c 'hi'")
    _RESOLVED = (
        "$ErrorActionPreference = 'Stop'; trap { continue }; "
        "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; Write-Output 'hi'")

    @staticmethod
    def _denote_c(source: str) -> Denotation:
        tree = _script(source)
        use = [
            node for node in tree.walk_in_order()
            if isinstance(node, Ps1CommandInvocation) and get_command_name(node) == 'c'
        ][-1]
        return Ps1ModelCache(tree).commands.denotation(use)

    def test_the_model_refuses_the_alias_where_the_resuming_trap_makes_the_use_live(self):
        self.assertEqual(self._denote_c(self._INPUT), Denotation(CommandKind.UNKNOWN, None))

    def test_the_deobfuscator_leaves_the_call_below_the_resuming_trap_alone(self):
        self._assertKept(self._INPUT)

    def test_resolving_the_alias_would_make_the_output_disagree_with_the_input(self):
        # The second `Set-Alias` fails on the read-only alias and `Stop` makes that failure
        # terminating, so the trap resumes at the call while `c` is still `Write-Error`, whose error
        # the trap swallows as well.
        self.assertEqual(CLAIM_TRANSCRIPTS[self._INPUT], ())
        self.assertEqual(CLAIM_TRANSCRIPTS[self._RESOLVED], ('OUT\tSystem.String\thi',))
        self.assertNotEqual(CLAIM_TRANSCRIPTS[self._INPUT], CLAIM_TRANSCRIPTS[self._RESOLVED])


class TestPs1AReadOnlyAliasConflictIsNotResolvedAsARebind(TestBase):

    _INPUT = "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; c 'hi'"
    _RESOLVED = "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; Write-Output 'hi'"

    def test_the_input_and_its_resolved_form_run_different_commands_on_the_host(self):
        self.assertEqual(
            CLAIM_TRANSCRIPTS[self._INPUT][-1],
            'ERROR\tMicrosoft.PowerShell.Commands.WriteErrorException'
            '\tMicrosoft.PowerShell.Commands.WriteErrorException')
        self.assertEqual(CLAIM_TRANSCRIPTS[self._RESOLVED][-1], 'OUT\tSystem.String\thi')

    def test_the_model_does_not_resolve_the_call_the_conflict_left_unbound(self):
        tree = _script(self._INPUT)
        use = [
            node for node in tree.walk_in_order()
            if isinstance(node, Ps1CommandInvocation) and get_command_name(node) == 'c'
        ][-1]
        self.assertEqual(
            Ps1ModelCache(tree).commands.denotation(use),
            Denotation(CommandKind.UNKNOWN, None))
