"""
What Windows PowerShell 5.1 does, measured, rather than what we believe it does.

Every other expectation about PowerShell in this suite was written by us, so wherever we
misunderstand the language the tests agree with us. These do not: they ask a real 5.1 host and
compare. They skip where no host is available, which is why
`TestPs1OracleIsAvailableOnWindows` is gated on the platform instead — a Windows run that quietly
stops measuring is the failure this whole file would not otherwise notice.

Two ledgers, because two different things are being recorded and they age differently.
`DIVERGENCES` are deliberate and permanent: our model answers a question 5.1 answers differently,
on purpose. `DEFECTS` are places we are measurably wrong, and each is temporary. Both are checked
in both directions, so neither a fix nor a regression can pass unremarked, and each entry states
what 5.1 does and what we do so that a failure can be read without leaving this file.
"""
from __future__ import annotations

import base64
import concurrent.futures
import functools
import inspect
import json
import pathlib
import sys
import unittest

from collections import Counter
from collections.abc import Callable, Sequence
from unittest.mock import patch

from test import TestBase
from test.lib.scripts.ps1 import corpus, oracle
from test.lib.scripts.ps1.test_parser_shape import CORPUS as SHAPES
from test.lib.scripts.ps1.oracle import (
    Behaviour,
    OracleError,
    behaviour,
    behaviours,
    command_names,
    echo,
    host_info,
    parse_reports,
    windows_powershell,
)

from refinery.lib.scripts.ps1 import data
from refinery.lib.scripts.ps1.model import Ps1ErrorNode
from refinery.lib.scripts.ps1.parser import Ps1Parser
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer

#: Questions our model answers differently from 5.1 on purpose. Permanent.
DIVERGENCES: dict[str, str] = {
    'a < b':
        '5.1 reserves `<` and reports RedirectionNotSupported. We parse an input redirection and '
        'keep its source, which is what Ps1InputRedirection exists for.',
    'echo a < b':
        'The same reservation, reached through a command argument.',
    'Get-Content < in.txt':
        'The same reservation. The corruption ledger rests on this one: the operator moves '
        'nothing, so the file behind it is never written.',
    'Get-Content < in.txt > out.txt':
        'The same reservation, with the one redirection 5.1 does support standing behind it.',
    'class C : B { [int] $P; [void] M() { 1 } }':
        '5.1 reports TypeNotFound because ParseInput resolves a class base type against the '
        'assemblies already loaded. That is name resolution, not grammar, and a parser that '
        'refused every unresolvable type could not read a script written against a module it '
        'cannot see.',
}

#: Places we are measurably wrong about 5.1. Each is a defect to fix, not a decision.
DEFECTS: dict[str, str] = {
    '()':
        '5.1 reports ExpectedExpression. We build Ps1ParenExpression(expression=None) and call it '
        'well formed, so the tool can emit a script 5.1 refuses.',
    '1 + ()':
        'The same empty parenthesis, as an operand.',
    '$a.Length ()':
        '5.1 reports UnexpectedToken and ExpectedExpression. We read a property access followed '
        'by an empty parenthesis.',
    '$x = 3.ToString()':
        'The same empty parenthesis, reached by the boundary rule rather than by a property '
        'access: a numeral swallows the dot that touches it, so 5.1 and we both read the command '
        '`3.ToString` and hand it `()` — and only 5.1 refuses the empty bracket. `3.ToString(1)` '
        'is accepted by both, which is what says the divergence is the bracket and not the word.',
    'foo (a, b)':
        '5.1 reads `a` as a command name inside the bracket and then reports MissingArgument at '
        'the comma. We read an array of two bare words.',
    '$x = a, b':
        'The same shape as an assigned value: 5.1 reads `a` as a command name and reports '
        'MissingArgument. We read a call to `a` and drop the comma with it, so the assignment '
        'prints back as `$x = a b`, which is a second defect in the same source.',
    '1 | 2':
        '5.1 reports ExpressionsMustBeFirstInPipeline: an expression may stand only as the first '
        'element of a pipeline, and after a pipe it wants a command. We accept it, so the tool can '
        'emit a pipeline 5.1 refuses. `dir | & $sb` is how the same thing is written.',
    "1 | 'a'":
        'The same rule, with a string as the second element.',
    'dir | $sb':
        'The same rule. This is the shape it costs something to get wrong: a script block behind a '
        'pipe has to be invoked, and 5.1 will not read the bare variable there.',
    'dir | @{ a = 1 }':
        'The same rule, with a hash literal as the second element.',
    'Get-Process | $x > out.txt':
        'The same rule. `ParseInput` reports the error and still returns a tree, which is why a '
        'transcript of one can record a shape for a script 5.1 refuses.',
    '$t = 0xFFFFFFFFFFFFFFFFF; Write-Output (,$t); Write-Output $t':
        '5.1 reports NumericConstantTooLarge: a hexadecimal literal is read as the bit pattern of '
        'the smallest signed type that holds it, and seventeen digits fit neither Int32 nor Int64, '
        'so there is no value for it to denote. We read it as an arbitrary-width Python integer '
        'and accept it, which is the same open-endedness that reads `0xFFFFFFFF` as 4294967295 '
        'where 5.1 reads -1.',
    '$t = 79228162514264337593543950336d; Write-Output (,$t); Write-Output $t':
        'The same open-endedness, reached by a `d`-suffixed numeral: the type\'s maximum plus one '
        'is past everything a `System.Decimal` stores, so 5.1 reports BadNumericConstant and '
        'there is no value for the numeral to denote. We accept the token, and the value domain '
        'refuses to read it, so no fold answers for a number the host does not have — but the '
        'parser does not refuse the source as 5.1 does.',
}


#: Snippets whose deobfuscation writes something different from the snippet on purpose. The unit's
#: default strips a statement whose only effect is a value on the success output stream, treating the
#: input as a standalone script whose console output is not the artifact; `ps1 -k` keeps it. The
#: error stream is read the same way: a statement-terminating error 5.1 reports and steps over leaves
#: a record nothing here reads, so a raise whose only effect is that record, or an inert handler that
#: merely suppressed one, is removed without changing the artifact. So a divergence here is the
#: documented behaviour of that default and not a bug, which is why it is held apart from
#: `BEHAVIOUR_DEFECTS`. Both tables are checked against the measured set in both directions, so a
#: divergence that stops happening and a new one that starts both fail.
BEHAVIOUR_DIVERGENCES: dict[str, str] = {
    "$Null = [Int]'abc'; Write-Host 'A'":
        'The cast is removed. 5.1 reports the failed conversion, steps over it and runs `A`, so the '
        'only difference is the error record the removal drops; the error stream, like the success '
        'stream, is not the artifact. `ps1 -k` keeps the cast.',
    "$Null = 1 / 0; Write-Host 'A'":
        'The same in its division spelling, so that neither entry rests on the cast.',
    "function K { $Null = [Int]'abc' }; K; Write-Host 'A'":
        'The same fault in a called body: the definition and its only call are removed together and '
        '`A` runs, where the snippet also left the error record the cast raised.',
    "trap { continue }; zzq0000=5; Write-Host 'after'":
        'The handler is removed. The CommandNotFound 5.1 raises for a bareword it cannot resolve is '
        'statement-terminating and steps over with or without the `trap`, so `after` runs and the '
        'removal only lets its record through.',
    "$v = 'a'; & ([ScriptBlock]::Create('$v + \"b\"')); Write-Output (1 + 1)":
        'The created block is inlined as the statements it spells and the one statement it is '
        'becomes the bare value `$v + "b"`, which the strip removes as console output — the '
        'documented default the other entries of this table state. `ps1 -k` keeps the value.',
    "[int]'a'; Write-Host 'after'":
        'The cast is removed, as its `$Null =` form is. 5.1 reports the failed conversion, steps '
        'over it and runs `after`, so the only difference is the error record the removal drops.',
    "trap { }; [int]'a'; Write-Host 'after'":
        'The cast and the empty handler are removed. The handler resumes after reporting what it is '
        'offered, so 5.1 reports the failed conversion and runs `after` with or without it, and the '
        'removal only drops that record.',
    "$(trap { continue }); [int]'a'; Write-Host 'after'":
        'The cast is removed. The `trap` stands in the subexpression and never sees it, so 5.1 '
        'reports the failed conversion and runs `after`, and the removal only drops that record.',
    "Get-Item nope -ErrorAction Continue; Write-Host 'after'":
        'The command is removed. It reports a path it cannot find and does nothing else, and 5.1 '
        'runs `after`, so the only difference is that record.',
    "Get-Date -c; Write-Output 'ran'":
        'The command is removed. 5.1 finds no parameter `-c` to bind, reports that and runs `ran`, '
        'so the only difference is the error record.',
    "try { item =5 } catch {}; Write-Host 'after'":
        'The `try` is removed with the command in it. `item =5` reports a path it cannot find, an '
        'error the `catch` is never offered, and 5.1 runs `after`; the removal only drops that '
        'record.',
}

#: Snippets whose deobfuscation does not behave like the snippet. Each is a semantics defect: the
#: output must do the same thing as the input. Each entry states what the snippet writes and what
#: its output writes instead, so a failure can be read here.
#:
#: The variable entries are each a claim of the corruption ledger as well, and a defect that ledger
#: already carries as a marked test. That the two agree entry for entry matters there: the ledger
#: reaches its verdict by asking whether a store survived in the tree, and this reaches it by
#: running both scripts, so neither is evidence for the other.
#:
#: An entry this table holds alone would not have that second witness, and every test in this file
#: is skipped where no PowerShell host is available — so on a machine without one such an entry
#: ratchets in neither direction, and a fix and a regression are alike invisible. Every entry needs
#: a witness of its own shape somewhere host-free. They are carried by `test_corruptions.py`, which
#: asks whether a store survived in the tree and what the reads below it can still print. That is
#: not evidence for what is written here, because this reaches its verdict by running both scripts.
#: A shape made up to show its defect has a witness marked as not to be fixed: it states the right
#: behaviour but never runs, so such an entry ratchets only where a host is available.
BEHAVIOUR_DEFECTS: dict[str, str] = {
    "$x = 1, 2, 3; $c = @('$x[1] = 9')[(Get-Random -Maximum 1)]; "
    'function f { iex $c }; f; Write-Output $x[1]':
        'The read is folded to `2` where the snippet writes `9`. The payload runs in the body of '
        'the function that calls it and stores through `$x`, which a bare name there reads from '
        'the caller; code nobody can read is taken to write only the scope it runs in.',
    "$x = 1, 2, 3; $c = @('$x[0] = 9')[(Get-Random -Maximum 1)]; "
    '& ([scriptblock]::Create($c)); Write-Output $x':
        'The read is folded to `1 2 3` where the snippet writes `9 2 3`. The payload stores '
        'through `$x` from a block created from the string, which runs in a scope of its own and '
        'reads the variables of its caller; code nobody can read is taken to write only the '
        'scope it runs in.',
    "$x = 'a'; 1 | ForEach-Object { Write-Output $local:x }; $x = 'b'":
        'The store is removed and the read writes `$null` where the snippet writes `a`: the same '
        'scope, read rather than written.',
    "$x = 'a'; . { Write-Output $local:x }; $x = 'b'":
        'The same through a dot, which runs the block in its caller\'s scope as `ForEach-Object` '
        'does.',
    "$x = 'a'; $c = '$script:x = \"b\"'; function f { iex $c }; f; Write-Host $x":
        'The read is folded to `a` across a call that rewrites it: the string carries a write to '
        '`$x`, so the snippet prints `b`.',
    '$x = 1, 2, 3; $y = $($x); [Array]::Reverse($x); Write-Output $y':
        'The read is folded to the reversal. A subexpression collects a fresh array rather than '
        'handing the object over, so the two names hold two arrays and the snippet writes `1 2 3`. '
        '`Ps1Simplifications` rewrites `$($x)` to `$x` before the alias relation is built, minting '
        'a share the script does not have, so the defect is in that pass rather than in the '
        'aliasing.',
    "function K { $Null = 1 }; K; $b = { K }; Write-Host $b":
        'The snippet writes ` K `, the text between the braces of the block, and the output writes '
        'that block laid out over three lines. The printer lays out every block anew, so parsing '
        'and printing back alone changes what a script that writes a block out prints.',
    "$env:B = 'function K { Write-Host P }'; Invoke-Expression $env:B; function K { 42 }; "
    "$x = K; Write-Output $x; $env:C = 'K'; Invoke-Expression $env:C":
        'The `function` definition shadows one an `Invoke-Expression` above it bound under the same '
        'name, and removing it uncovers the shadowed body rather than leaving the name unbound. Both '
        'strings are resolved, so the output holds the payload definition and calls it, where the '
        'snippet calls the definition standing in its own text. This is the risk a name-keyed '
        'removal takes when it stops requiring that the tree be the whole story: not a call to a '
        'name nothing defines, but a call to a body the input never ran.',
    "Update-TypeData -Force -TypeName System.String -MemberName Length -MemberType ScriptProperty "
    "-Value { 99 }; Write-Host 'abc'.Length":
        'The same gap reached through folding rather than removal, and aimed at a member the '
        'metadata proves inert: `Length` is re-pointed to a script property and the read is '
        'folded to the number the metadata carries, so the output prints a value 5.1 never '
        'produces.',
    "$x = 'a'; function f { iex $c }; $c = @('$script:x = 5')[(Get-Random -Maximum 1)]; f; "
    'Write-Output $x':
        'The read is folded to `a` where the snippet writes `5`: the payload the called '
        'function runs sets `$script:x`, and code nobody can read in another body is read as '
        'writing nothing here.',
    "$x = 'a'; $c = @('$script:x = 5')[(Get-Random -Maximum 1)]; & ([scriptblock]::Create($c)); "
    'Write-Output $x':
        'The same, with the payload run as a created block, whose scope of its own does not '
        'stop a `$script:` write.',
    "$x = 'a'; $c = @('function Write-Host { $script:x = 5 }')[(Get-Random -Maximum 1)]; iex $c; "
    "$x = 'b'; Write-Host 'hi'; Write-Output $x":
        'The read is folded to `b` where the snippet writes `5`: the payload defines a '
        'function `Write-Host` that sets `$script:x`, and the later `Write-Host` runs it. Once '
        'code nobody can read has run, a call of any name may run code nobody can read.',
    "$c = @('function Write-Host { $h.k[0] = 9 }')[(Get-Random -Maximum 1)]; iex $c; "
    "$x = 1, 2, 3; $h = @{ k = $x }; Write-Host 'hi'; Write-Output $x":
        'The same, with the redefined command storing through the table that holds the array: '
        'the read is folded to `1 2 3` where the snippet writes `9 2 3`.',
    '$x = 1, 2; Write-Output ([object]::ReferenceEquals($x, $x))':
        'Both reads are replaced by copies, so the call compares two arrays and writes `False` '
        'where the snippet writes `True`. Nothing stores into the array, and a copy is still '
        'told apart from it by its identity.',
    '$x = 1, 2; $y = Sort-Object -InputObject $x; Write-Output ([object]::ReferenceEquals($x, $y))':
        'The same, with the second array handed back by `Sort-Object -InputObject`.',
    "$x = 1, 2; [AppDomain]::CurrentDomain.SetData('k', $x); "
    "Write-Output ([object]::ReferenceEquals($x, [AppDomain]::CurrentDomain.GetData('k')))":
        'The same, with the second array read back from the application domain\'s data.',
    '$y = 1, 2; $z = $y * 1; Write-Output ([object]::ReferenceEquals($y, $z))':
        'The same, with the second array made by `*` by a count of one, which returns its left '
        'operand.',
    '$y = 1, 2; $n = 1; $z = $y * $n; Write-Output ([object]::ReferenceEquals($y, $z))':
        'The same, with a count that is one only at run time.',
    '$y = 1, 2; $z = $y * 1.4; Write-Output ([object]::ReferenceEquals($y, $z))':
        'The same, with a count that converts to one.',
    '$x = 1, 2, 3; $b = @(([object[]]$x)); Write-Output ([object]::ReferenceEquals($x, $b))':
        'The same, with the second array made by `@( )` around a cast to an array type.',
    '$x = 1, 2, 3; $a, $b = ,$x; Write-Output ([object]::ReferenceEquals($x, $a))':
        'The same, with the second array the one element a multi-assignment gives its first '
        'name.',
    '$x = 1, 2, 3; $b = $null; $b += $x; Write-Output ([object]::ReferenceEquals($x, $b))':
        'The same, with the second array made by `+=` onto `$null`, which gives back its right '
        'operand.',
    "$x = 'a'; function f { $ExecutionContext.SessionState.PSVariable.Remove('x') }; f; "
    'Write-Output $x':
        'The read is folded to `a` where the snippet writes `$null`. `PSVariable.Remove` removes '
        'the nearest variable of the name up the scope chain, which is the caller\'s; it is read '
        'as removing one of the scope the call runs in.',
    "$x = 'a'; & { $ExecutionContext.SessionState.PSVariable.Remove('x') }; Write-Output $x":
        'The same, with the removal run in a child block.',
    "$x = 'a'; function f { Remove-Item variable:x }; f; Write-Output $x":
        'The same, with the variable removed through the `Variable:` drive.',
    '$c = 1; function f { (Get-Variable c).Value++ }; f; Write-Output $c':
        'The read is folded to `1` where the snippet writes `2`. `Get-Variable` in the function '
        'hands out the caller\'s `$c`, and the wildcard pass rewrites the increment of its '
        '`Value` to one of a local `$c`.',
    "$v = Get-Variable ErrorActionPreference; $v.Value = 'Stop'; trap { continue }; "
    "Write-Output ([int]'a'); Write-Output 'after'":
        'The same, with the preference set through the variable `Get-Variable` hands out.',
    "$x = 1, 2, 3; $c = @('$x[1] = 9')[(Get-Random -Maximum 1)]; & { iex $c }; Write-Output $x[1]":
        'The read is folded to `2` where the snippet writes `9`: the payload runs in a child '
        'block and stores through the `$x` a bare name there reads from the caller.',
    "$x = 1, 2, 3; $c = @('$x[1] = 9')[(Get-Random -Maximum 1)]; "
    '$ExecutionContext.InvokeCommand.InvokeScript($c) | Out-Null; Write-Output $x[1]':
        'The same, with the payload run by `InvokeScript`.',
    "$x = 1, 2, 3; (,$x).ForEach('SetValue', 9, 0); Write-Output $x[0]":
        'The read is folded to `1` where the snippet writes `9`: `SetValue` invoked by name '
        'through `ForEach` is read as changing nothing.',
    '$x = 1, 2, 3; ,$x | ForEach-Object SetValue 9 0; Write-Output $x[0]':
        'The same, invoked by name through `ForEach-Object`.',
    '$x = 1, 2, 3; $x.get_SyncRoot()[0] = 9; Write-Output $x[0]':
        'The same, with the store made through the array `get_SyncRoot` hands back.',
    '$x = 1, 2, 3; [Collections.ArrayList]::Adapter($x).set_Item(0, 9); Write-Output $x[0]':
        'The same, with the store made by the `set_Item` of an adapter wrapping the array.',
    "$x = 1, 2, 3; $h = @{ k = $x }; Write-Output ($x -join (& { $h.k[0] = 9; ',' }))":
        'The left operand is replaced by a copy, so the join writes `1,2,3` where the snippet '
        'writes `9,2,3`: the right operand stores through the table after the left one named '
        'the array, and a change is ordered against the whole statement.',
    "[psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')::Add('System.Math', [string]); "
    "iex 'Write-Host ([System.Math].FullName)'":
        'The text is run in the script. 5.1 resolves a type name when the code spelling it is '
        'compiled, and text is compiled when it runs, after the table maps `System.Math` to '
        '`String`: the snippet writes `System.String`. Written into the script, the name is '
        'resolved before the table changes, and the output writes `System.Math`. The table is '
        'looked up by name, which is read as no write to it at all.',
    "[psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')::Add('System.Math', [string]); "
    "iex 'try { throw ''x'' } catch { $k = [System.Math]::Sqrt(36); Write-Host ''rest'' }; Write-Host ''after'''":
        'The text is run in the script and the call is removed as one that cannot fail. Run from '
        'text, `[System.Math]` is `String`, which has no `Sqrt`: the call fails and skips the rest '
        'of the `catch` body, so the snippet writes the error and `after`; the output writes `rest` '
        'and `after`.',
    "function f { [CmdletBinding()] param(); $null = [int]'a'; Write-Host 'f-rest' }; f -ErrorAction Stop; Write-Host 'after'":
        'The rest of the function runs. `-ErrorAction Stop` sets the preference of the advanced '
        'function it is handed to, so the failing cast ends the call and the snippet writes the '
        'error and `after`; the output writes `f-rest` and `after`. Which bodies a call runs '
        'under a preference is the interprocedural milestone (cluster 1f).',
    "$env:zq = 'ab'; Remove-Item env:*; Write-Output ($env:zq + 1)":
        'The read is folded to `ab1` where the snippet writes `1`: `Remove-Item env:*` removes '
        'every name the drive holds, so the name reads `$null`, which the addition converts to '
        'the empty string.',
    "[Environment]::SetEnvironmentVariable('ComSpec', 'x'); Write-Output $env:ComSpec":
        'The read is folded to the path the machine gave `ComSpec` where the snippet writes `x`: '
        'the .NET method writes the name of the host process, and no `$env:` occurrence spells '
        'the store, so the name is read as never written and the ambient default answers.',
    "Get-Item -Filter x | Out-Null; Write-Output 'after'":
        'The lookup is removed where the snippet writes `MissingMandatoryParameter` before it '
        'runs: its output is discarded, and a removal does not ask whether the binder rejects it.',
    "Set-Variable x 'a' -Option ReadOnly; $x = 'b'; Write-Host $x":
        'The output writes `b` where the snippet reports VariableNotWritable and writes `a`: the '
        'store into the read-only variable fails, and the read is folded to the value it failed '
        'to store.',
    "trap { continue }; $v = 'orig'; if ($Host) { $null = [int]'x'; foreach ($v in 1, 2) { } }; Write-Host $v":
        'The output writes `2` where the snippet writes `orig`: the trap resumes after the `if`, '
        'so the loop never runs, and the trap and the failing cast are removed because a loop '
        'variable is not counted among the writes the trap skips.',
    "'x' | Get-Variable -Name { Write-Host 'ran'; 'Host' } | Out-Null":
        'The output is empty where the snippet writes `ran`: a block handed to a parameter that '
        'takes pipeline input runs once per input, and the statement is removed as a lookup '
        'without effect.',
    "$c = [char[]]('x', 'y'); $sr = [IO.StringReader]::new('ab'); $null = $sr.ReadBlock($c, 0, 2); "
    "Write-Output ($c -join '')":
        'The read is folded to `xy` where the snippet writes `ab`: `ReadBlock` fills the array it '
        'is handed, and it is not among the calls that are read as writing their argument.',
    "function f { $p = 'a,b' -split ','; $p[0] = 5; $p[0] + 1 }; Write-Host (f)":
        'The call is folded to `6` where the snippet writes `51`: `-split` hands out a '
        '`String[]`, so the store converts 5 to text, and the interpreter keeps the number.',
    "function f { $b = [Convert]::FromBase64String('QQ=='); $b[0] -shl 7 }; Write-Host (f)":
        'The call is folded to `8320` where the snippet writes `128`: an element of the `Byte[]` '
        'is a Byte, a shift of a Byte computes in the Byte, and the interpreter shifts an Int32.',
    '$qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq = $args.Count; '
    'function f { Write-Host $script:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq }; f':
        'The output writes an empty line where the snippet writes `0`: the long name is renamed '
        'at its store and not at the read qualified by `script:`, and the store is then removed.',
    'function f { param($qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq) '
    'Write-Host "[$qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq]" }; '
    'f -qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq 5':
        'The output writes `[]` where the snippet writes `[5]`: the parameter is renamed and the '
        'call still names it by its old name.',
    "function g { 'one' }; function f { g }; function g { 'two' }; $r = f; Write-Host $r":
        'The call is folded to `one` where the snippet writes `two`: the interpreter keeps one '
        'body per name and runs the first, where 5.1 runs the body live at the call.',
    "Set-Alias g Write-Output; function g { 'x' }; function b { g 'y' }; Write-Host (b)":
        'The call is folded to `x` where the snippet writes `y`: the interpreter runs the function '
        'by its name, where the alias of that name outranks it.',
    "function New-Object { 'mine' }; function f { New-Object byte[] 2 }; Write-Host (f)":
        'The call is folded to `0 0` where the snippet writes `mine`: the interpreter runs its own '
        '`New-Object` by name, where the script function of that name outranks the cmdlet.',
    "$v = Get-Variable ErrorActionPreference; $v.Value = 0; throw 'x'; Write-Host 'after'":
        'The output writes nothing where the snippet writes `after`: the preference is set to '
        '`SilentlyContinue` through its variable object, which is not read as a write of it, so '
        'the line after the `throw` is removed as one that never runs.',
    "$ExecutionContext.SessionState.PSVariable.Get('ErrorActionPreference').Value = 0; throw 'x'; "
    "Write-Host 'after'":
        'The same, with the variable object reached through the session API.',
    '$x = $args.Count; Write-Host ((1, $x, 3)[0, 1] + (5, 6)).Count':
        'The output writes `3` where the snippet writes `4`: the array on the right is appended '
        'as one element where `+` adds its elements.',
    "$ic = $ExecutionContext.InvokeCommand; function Payload { Write-Host 'boom' }; "
    "$null = $ic.InvokeScript(@('Payload')[(Get-Random -Maximum 1)])":
        'The output reports CommandNotFound where the snippet writes `boom`: `InvokeScript` on a '
        'held command intrinsics object is not read as running code, so the function it runs by '
        'name is removed.',
    "$ic = $ExecutionContext.InvokeCommand; function Payload { 'boom' }; "
    "Write-Host $ic.ExpandString('$(Payload)')":
        'The same with `ExpandString`, whose subexpression calls the function.',
    'function Invoke-It { [CmdletBinding()] param() '
    "$null = $PSCmdlet.InvokeCommand.InvokeScript(@('Payload')[(Get-Random -Maximum 1)]) }; "
    "function Payload { Write-Host 'boom' }; Invoke-It":
        'The same with the command intrinsics of an advanced function, `$PSCmdlet.InvokeCommand`.',
    'Write-Output ~abc | ForEach-Object { "[$_]" }':
        'The output writes `[~]` and `[abc]` where the snippet writes `[~abc]`: a bare word that '
        'starts with a character the lexer does not list is read as that character alone.',
    'Write-Output ^http | ForEach-Object { "[$_]" }':
        'The same with `^`.',
    'Write-Output €100 | ForEach-Object { "[$_]" }':
        'The same with `€`.',
    "Set-Alias zz Write-Output; $sb = [scriptblock]::Create(@('Set-Alias zz Write-Host')[(Get-Random -Maximum 1)]); "
    "Invoke-Command -NoNewScope -ScriptBlock $sb; $v = zz 'hello'; Write-Host \"[$v]\"":
        'The output writes `[hello]` where the snippet writes `hello` and `[]`: the block runs in '
        'the caller\'s scope and rebinds the alias, and `-NoNewScope` is not read as running '
        'there, so the use after it is resolved to the old target.',
    "Write-Host ([Text.Encoding]::UTF16.GetString([byte[]](65, 0))); Write-Host 'after'":
        'The output writes `A` where the snippet reports InvokeMethodOnNull: .NET has no '
        '`Encoding.UTF16`, and the fold decodes any name Python knows.',
    "Write-Host ([Text.Encoding]::Latin1.GetString([byte[]](72, 105))); Write-Host 'after'":
        'The same with `Latin1`, which .NET Framework does not have.',
    'Write-Host ([Text.Encoding]::Default.GetString([byte[]](0x80)))':
        'The output writes U+0080 where the snippet writes `€`: `Default` is the host\'s ANSI code '
        'page, and the fold decodes it as Latin-1.',
    "Set-StrictMode -Version 2; try { Write-Host 'abc'.Foo } catch { Write-Host 'caught' }":
        'The output writes an empty line where the snippet writes `caught`: under strict mode 2 '
        'a missing member raises, and the fold reads it as `$null`.',
    "function f { [Alias('Get-Date')] param() Write-Host 'boom' }; $null = Get-Date":
        'The output writes nothing where the snippet writes `boom`: the alias attribute binds '
        '`Get-Date` to the function when it is defined, and the call is removed as a cmdlet call '
        'without effect.',
    "Write-Host ('{0:X}' -f '255')":
        'The output writes `FF` where the snippet writes `255`: .NET applies no numeric format to '
        'a String, and the fold converts it to a number.',
    "Write-Host ('{0:X}' -f -1L)":
        'The output writes `FFFFFFFF` where the snippet writes `FFFFFFFFFFFFFFFF`: the fold masks '
        'every negative number to 32 bits.',
    "Write-Host ('a{b' -f 1); Write-Host 'after'":
        'The output writes `a{b` where the snippet reports FormatError: a brace outside a format '
        'item raises, and the fold keeps it as text.',
    "Write-Host ('stra' + [char]0xDF + 'e').ToUpper().Length":
        'The output writes `7` where the snippet writes `6`: .NET maps case one character to one, '
        'and the fold maps `ß` to `SS`.',
    "Write-Host ([char]0x1C + 'abc').Trim().Length":
        'The output writes `3` where the snippet writes `4`: U+001C is no white space to .NET, and '
        'the fold trims it.',
    "Write-Host 'abc'.Replace('', 'x'); Write-Host 'after'":
        'The output writes `xaxbxcx` where the snippet reports ArgumentException: .NET refuses an '
        'empty text to replace.',
    "Write-Host 'abc'.Substring(1, -1); Write-Host 'after'":
        'The output writes an empty line where the snippet reports ArgumentOutOfRangeException.',
    "Write-Host 'abc'.Remove(3); Write-Host 'after'":
        'The output writes `abc` where the snippet reports ArgumentOutOfRangeException: .NET '
        'Framework refuses to remove from the end of the text.',
    "Write-Host 'a b'.Split('').Count":
        'The output writes `1` where the snippet writes `2`: an empty separator splits on white '
        'space in .NET.',
    "# c\rWrite-Host 'x'":
        'The output is empty where the snippet writes `x`: a lone carriage return ends a line, and '
        'the lexer reads the rest of the script as the comment.',
    "Write-Error 'e' -ErrorAction SilentlyContinue; Set-Alias zzq Write-Host; $s = ${variable:?}; zzq $s":
        'The output writes `False` where the snippet writes `True`: `${variable:?}` reads the '
        'success of the `Set-Alias`, which is removed, so it reads that of the `Write-Error`.',
    "Set-Alias zzq Write-Host; zzq 'a'; "
    "Write-Output ($null -ne $ExecutionContext.InvokeCommand.GetCommand('zzq', 'Alias'))":
        'The output writes `False` where the snippet writes `True`: the alias is looked up by the '
        'command intrinsics, which is not read as a lookup, so its definition is removed.',
    "Write-Host ([regex]::Replace('abc', '(b)', '[$1]', 4))":
        'The output writes `a[b]c` where the snippet writes `a[$1]c`: option 4 is '
        '`ExplicitCapture`, under which `(b)` captures nothing, and the fold ignores the bit.',
    "Write-Host ([regex]::Replace('ab', 'a|ab', 'x', 'RightToLeft'))":
        'The output writes `xb` where the snippet writes `x`: matching from the right finds `ab`, '
        'and the fold reverses the matches found from the left.',
    "Write-Host ('abc' -replace '[a-z-[aeiou]]', 'x')":
        'The output writes `abc` where the snippet writes `axx`: .NET reads a class subtraction, '
        'and Python reads another class.',
    "Write-Host ('a{,3}' -replace 'a{,3}', 'x')":
        'The output writes `xx{x,x3x}x` where the snippet writes `x`: .NET reads `{,3}` as text, '
        'and Python as a quantifier.',
    "Write-Host ([BitConverter]::ToString([byte[]](1, 2), 2, 0)); Write-Host 'after'":
        'The output writes an empty line where the snippet reports ArgumentOutOfRangeException: '
        'a start index at the end of the bytes raises.',
    '$ErrorView = Get-Item .; Write-Host ($ErrorView | Get-Member)[0].Name':
        'The output writes `Clone` where the snippet writes `LinkType`: the variable is typed as '
        'the String a pristine session holds in it, not as what the script stores.',
    "[object]$q = 'abc'; Write-Host ($q | Get-Member)[0].Name":
        'The output writes `Equals` where the snippet writes `Clone`: a constraint to `[object]` '
        'is taken as the type of the value, which stays a String.',
    "$cmp = [Collections.Generic.Comparer[int]]::Create([Comparison[int]]{ param($a, $b) Write-Host 'cmp'; 0 }); "
    '$null = [Array]::BinarySearch(@(1, 2, 3), 2, $cmp)':
        'The output writes nothing where the snippet writes `cmp`: the search calls the comparer, '
        'which runs the block, and the call is removed as one without effect.',
    "$l = [Lazy[object]]::new([Func[object]]{ Write-Host 'made'; 1 }); "
    '$l | Select-Object -ExpandProperty Value | Out-Null':
        'The output writes nothing where the snippet writes `made`: reading `Value` runs the '
        'factory, and the pipeline is removed as one without effect.',
    '$e = (1, 2, 3).GetEnumerator(); $e | Out-Null; Write-Host $e.MoveNext()':
        'The output writes `True` where the snippet writes `False`: the pipeline drains the '
        'enumerator, and it is removed as one without effect.',
    "function Payload { Write-Host 'boom' }; $sb = [System.Management.Automation.Language.Parser]::ParseInput("
    "@('Payload')[(Get-Random -Maximum 1)], [ref]$null, [ref]$null).GetScriptBlock(); 1 | ForEach-Object -Process $sb":
        'The output reports CommandNotFound where the snippet writes `boom`: a block the parser '
        'API builds from data and `ForEach-Object` runs is not read as running code, so the '
        'function it calls is removed.',
    "$variable:ExecutionContext.InvokeProvider.Item.Set('function:Get-Date', 'Write-Host boom'); $null = Get-Date":
        'The output does not write `boom`: the function drive is written through '
        '`$variable:ExecutionContext`, which is not read as a takeover of the name, so the call '
        'is removed as a cmdlet call without effect.',
    "Write-Host ([type]'Foo]Bar'); Write-Host 'after'":
        'The output does not parse where the snippet reports InvalidCastFromStringToType and '
        'writes `after`: the text is written as a type literal without checking that it is one.',
    "$h = @{ToString = 'x'}; try { Write-Host $h.ToString.Invoke() } catch { Write-Host 'caught' }":
        'The output writes `System.Collections.Hashtable` where the snippet writes `caught`: the '
        'key of the table shadows the method, so `Invoke` is called on a String.',
    'iex (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,'
    "[Convert]::FromBase64String('H4sIAAAAAAAEAHu/e394UWZJqq5HfnGJQkYmAK/hUkwQAAAA'))), "
    '[IO.Compression.CompressionMode]::Decompress)))).ReadToEnd()':
        'The output reports CommandNotFound where the snippet writes `hi`: the reader strips the '
        'byte order mark, and the inlined code keeps it as a command name.',
    '$e = [Text.Encoding]::Unicode; '
    'iex (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,'
    "[Convert]::FromBase64String('H4sIAAAAAAAEAAtnKGLIZChhSGXQZfBgyGcoBrIVGDKAYgD/LG9HGgAAAA=='))), "
    '[IO.Compression.CompressionMode]::Decompress)), $e)).ReadToEnd()':
        'The output reports CommandNotFound where the snippet writes `hi`: the encoding held in '
        'the variable is not read, and the payload is decoded as UTF-8.',
    'iex (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,'
    "[Convert]::FromBase64String('H4sIAAAAAAAEAAsvyixJ1fXILy5RyMgEAAUDLmYNAAAA'))), "
    "[IO.Compression.CompressionMode]::Compress)))).ReadToEnd(); Write-Host 'after'":
        'The output writes `hi` where the snippet reports ConstructorInvokedThrowException: a '
        'stream opened to compress cannot be read, and the inlining decompresses it anyway.',
    "$s = '76492d1116743f0423413b16050a5345MgB8AEwAcwB1AE0AdABUAEgATwA1ADMARwA4AG8AbQBvADUAMgBsAGYAZgBo"
    'AEEAPQA9AHwAOAA1AGEAZQBiAGYANQA5ADAAOQBhADkANgAxADkAMgBjADUAZgBmADUANgA0ADkAZABmADEAMQBiAGYAZABmAA'
    "==' | ConvertTo-SecureString -Key (1..16); $c = New-Object PSCredential('u', $s); "
    'Write-Host $c.GetNetworkCredential().Password':
        'The output reports ConstructorInvokedThrowException where the snippet writes `pw`: the '
        'SecureString is replaced by the String it decrypts to, which the credential refuses.',
    "$s = '76492d1116743f0423413b16050a5345MgB8AFUATwB2AG4ASAAyADEAZwBJADkAawBkADIAcQB4ADYAQwAxACsAawBG"
    'AFEAPQA9AHwAYgBlAGYAMAA3ADcANAA4ADUAZgAxAGIAOABlAGUANQAyADIANwBhAGYAMAA0AGMAYQAwADIAOQA1ADMAYgBhAA'
    "==' | ConvertTo-SecureString -Key (1..16); $c = New-Object PSCredential('u', $s); "
    'Write-Host $c.GetNetworkCredential().Password':
        'The same, and the plaintext `PwЖ1` is decrypted as `1`.',
}


#: What 5.1 writes for each script the corruption ledger's beliefs rest on. Every entry was read off
#: a running host rather than reasoned about, and the whole table is compared at once, so a belief
#: that was never true and a belief that has stopped being true fail the same way.
#:
#: `INFO` is what `Write-Host` produces, which since 5.0 writes an information record rather than
#: going straight to the console. An empty one is a read of a variable that holds nothing.
CLAIM_TRANSCRIPTS: dict[str, tuple[str, ...]] = {
    'function dec($d, $k) { $o = @(0) * $d.Length; '
    'for ($i = 0; $i -lt $d.Length; $i++) { $o[$i] = $d[$i] -bxor $k[$i % $k.Length] }; $o }; '
    '$key = 1, 2, 3; Write-Output (dec (4, 5, 6) $key)':
        ('OUT\tSystem.Int32\t5', 'OUT\tSystem.Int32\t7', 'OUT\tSystem.Int32\t5'),
    '$bytes = 72, 105; $s = [Text.Encoding]::ASCII.GetString($bytes); Write-Output $s; '
    '$buf = 0, 0; $buf[0] = 7':
        ('OUT\tSystem.String\tHi',),
    '$y = 1, 2; $z = $y * 2; $z[0] = 9; Write-Output $y':
        ('OUT\tSystem.Int32\t1', 'OUT\tSystem.Int32\t2'),
    '$k = 1, 2, 3; $h = @{ k = $k }; '
    'if ((Get-Random -Maximum 1) -eq 0) { $buf = 0, 0 } else { $buf = 1, 1 }; $buf[0] = 7; '
    'Write-Output $k':
        ('OUT\tSystem.Int32\t1', 'OUT\tSystem.Int32\t2', 'OUT\tSystem.Int32\t3'),
    "$b = 'Write-Host', 'hi'; $z = 0, 0; $z[0] = 1; iex ([string]::Join(' ', $b)); "
    "$n = @('Write-Host $b')[(Get-Random -Maximum 1)]; iex $n":
        ('INFO\thi', 'INFO\tWrite-Host hi'),
    "trap { continue }; 1/0; Write-Host 'after'":
        ('INFO\tafter',),
    "trap { continue }; $x = \"$(1/0)$(Set-Alias zzq Write-Output)\"; zzq 'hi'":
        (),
    "trap { Write-Host 'e'; continue }; [int]'a'; Set-Alias c Write-Output; c 'hi'":
        ('INFO	e', 'OUT	System.String	hi'),
    "trap { Write-Host 'e'; continue }; [int]'a'; Set-Alias c Write-Output; Write-Output 'hi'":
        ('INFO	e', 'OUT	System.String	hi'),
    "$x = 'a'; . { Remove-Variable x }; Write-Host $x":
        ('INFO\t',),
    "$x = 'a'; . { New-Variable x 'b' -Force }; Write-Host $x":
        ('INFO\tb',),
    "$x = 'a'; . { Write-Output 'b' -OutVariable x }; Write-Host $x":
        ('OUT\tSystem.String\tb', 'INFO\tb'),
    "Set-Variable global:y 'b'; Write-Host $global:y":
        ('INFO\tb',),
    "$x = 'a'; $false -and ($x = 'b'); Write-Host $x":
        ('OUT\tSystem.Boolean\tFalse', 'INFO\ta'),
    "$x = 'a'; $true -or ($x = 'b'); Write-Host $x":
        ('OUT\tSystem.Boolean\tTrue', 'INFO\ta'),
    "$x = @('b', 'a'); [Array]::Sort($x); Write-Host $x[0]":
        ('INFO\ta',),
    "trap { continue }; throw 'e'; Write-Host 'after'":
        ('INFO\tafter',),
    "[int]'a'; Write-Host 'after'": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'INFO\tafter',
    ),
    "trap { continue }; [int]'a'; Write-Host 'after'":
        ('INFO\tafter',),
    "trap { continue }; Write-Host 'one'; throw 'e'; Write-Host 'three'":
        ('INFO\tone', 'INFO\tthree'),
    "trap { continue }; if ($true) { throw 'e'; Write-Host 'tail' }; Write-Host 'next'":
        ('INFO\tnext',),
    "trap { continue }; foreach ($i in 1..2) { throw 'e'; Write-Host 'tail' }; "
    "Write-Host 'next'":
        ('INFO\tnext',),
    "trap { continue }; switch (1) { 1 { throw 'e'; Write-Host 'tail' } }; Write-Host 'next'":
        ('INFO\tnext',),
    "trap { continue }; try { throw 'e' } catch { throw 'f'; Write-Host 'tail' }; "
    "Write-Host 'next'":
        ('INFO\tnext',),
    "if ($true) { trap { continue }; Write-Host 'in'; throw 'e' }; Write-Host 'after'":
        ('INFO\tin', 'INFO\tafter'),
    "$x = 'a'; trap { $x = 'b'; continue }; throw 'e'; Write-Host $x":
        ('INFO\ta',),
    "trap { Write-Host 'outer'; continue }; if ($true) { trap { Write-Host 'inner'; continue }; "
    "throw 'e'; Write-Host 'tail' }; Write-Host 'next'":
        ('INFO\tinner', 'INFO\ttail', 'INFO\tnext'),
    "trap { Write-Host 'outer'; continue }; if ($true) { "
    "trap [System.IO.IOException] { Write-Host 'inner'; continue }; "
    "throw 'e'; Write-Host 'tail' }; Write-Host 'next'":
        ('INFO\touter', 'INFO\tnext'),
    "function A { Write-Host 'a' }; function B { Write-Host 'b' }; Set-Alias x A; "
    "trap { Set-Alias x B; continue }; throw 'e'; x":
        ('INFO\ta',),
    "function A { Write-Host 'a' }; function B { Write-Host 'b' }; Set-Alias x A; "
    "trap { Set-Alias x B -Scope 1; continue }; throw 'e'; x":
        ('INFO\tb',),
    "$ErrorActionPreference = 'Stop'; trap { continue }; "
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; c 'hi'":
        (),
    "$ErrorActionPreference = 'Stop'; trap { continue }; "
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; Write-Output 'hi'":
        ('OUT\tSystem.String\thi',),
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; c 'hi'": (
        'ERROR\tAliasNotWritable,Microsoft.PowerShell.Commands.SetAliasCommand'
        '\tSystem.Management.Automation.SessionStateUnauthorizedAccessException',
        'ERROR\tMicrosoft.PowerShell.Commands.WriteErrorException'
        '\tMicrosoft.PowerShell.Commands.WriteErrorException',
    ),
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; Write-Output 'hi'": (
        'ERROR\tAliasNotWritable,Microsoft.PowerShell.Commands.SetAliasCommand'
        '\tSystem.Management.Automation.SessionStateUnauthorizedAccessException',
        'OUT\tSystem.String\thi',
    ),
    "trap { break }; [int]'a'; Write-Host 'after'":
        ('THROW\tInvalidCastFromStringToInteger',),
    "trap { }; [int]'a'; Write-Host 'after'": (
        'ERROR\tInvalidCastFromStringToInteger'
        '\tSystem.Management.Automation.RuntimeException',
        'INFO\tafter',
    ),
    "Get-Item nope -ErrorAction Stop; Write-Host 'after'":
        ('THROW\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand',),
    "trap { continue }; Get-Item nope -ErrorAction Stop; Write-Host 'after'":
        ('INFO\tafter',),
    "Get-Item nope -ErrorAc Stop; Write-Host 'after'":
        ('THROW\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand',),
    "Get-Item nope -ErrorAction:Stop; Write-Host 'after'":
        ('THROW\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand',),
    "Get-Item nope -ErrorAction 1; Write-Host 'after'":
        ('THROW\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand',),
    "Get-Item nope -ErrorAction Continue; Write-Host 'after'": (
        'ERROR\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand'
        '\tSystem.Management.Automation.ItemNotFoundException',
        'INFO\tafter',
    ),
    "$ErrorActionPreference = 'Stop'; [int]'a'; Write-Host 'after'":
        ('THROW\tInvalidCastFromStringToInteger',),
    "throw 'e'; Write-Host 'after'":
        ('THROW\te',),
    "$x = $(trap { continue }; [int]'a'; 'in'); Write-Host $x":
        ('INFO\tin',),
    "$(trap { continue }); [int]'a'; Write-Host 'after'": (
        'OUT\t\t<null>',
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'INFO\tafter',
    ),
    "trap { continue }; $x = $([int]'a'; 'in'); Write-Host $x":
        ('INFO\t',),
    "$x = @(trap { continue }; [int]'a'; 'in'); Write-Host $x":
        ('INFO\tin',),
    "$x = 'a'; function f { Write-Host $x }; f; $x = 'c'":
        ('INFO\ta',),
    "$v = 'a'; & { Write-Host $v }; $v = 'c'":
        ('INFO\ta',),
    "$x = 'a'; & { Write-Host $script:x }; $x = 'b'":
        ('INFO\ta',),
    "$x = 'a'; function f { Write-Host $script:x }; f; $x = 'b'":
        ('INFO\ta',),
    "$x = 'a'; $sb = { Write-Host $x }; & $sb; $x = 'c'":
        ('INFO\ta',),
    "$x = 'a'; $sb = { Write-Host $x }; $x = 'c'; & $sb":
        ('INFO\tc',),
    "$x = 'a'; $sb = { Write-Host $x }; $sb.Invoke(); $x = 'c'":
        ('INFO\ta',),
    "$x = 'a'; Invoke-Command -ScriptBlock { Write-Host $x }; $x = 'c'":
        ('INFO\ta',),
    "$x = 'a'; 1..2 | ForEach-Object { Write-Host $x }; $x = 'c'":
        ('INFO\ta', 'INFO\ta'),
    "$x = 'a'; $ExecutionContext.InvokeCommand.InvokeScript('Write-Host $x'); $x = 'c'":
        ('INFO\ta',),
    "$x = 'a'; $c = 'Write-Host $x'; function f { iex $c }; f; $x = 'c'":
        ('INFO\ta',),
    "$script:y = 'b'; Write-Output $script:y":
        ('OUT\tSystem.String\tb',),
    "$global:y = 'b'; Write-Output $global:y":
        ('OUT\tSystem.String\tb',),
    "$s = 'x'; Write-Output $script:s":
        ('OUT\tSystem.String\tx',),
    "$script:s = 'x'; Write-Output $s":
        ('OUT\tSystem.String\tx',),
    '$n = 1; $n += 2; Write-Output $n':
        ('OUT\tSystem.Int32\t3',),
    "$s = 'a'; $s += 'b'; $s += 'c'; Write-Output $s":
        ('OUT\tSystem.String\tabc',),
    '$n = 1; $n++; Write-Output $n':
        ('OUT\tSystem.Int32\t2',),
    '$n = 5; $n -= 2; Write-Output $n':
        ('OUT\tSystem.Int32\t3',),
    "$c = 'Write-Out'; $c += 'put 5'; Invoke-Expression $c":
        ('OUT\tSystem.Int32\t5',),
    "$x = 'a'; function f { Write-Host (Get-Variable x -ValueOnly) }; f; $x = 'c'":
        ('INFO\ta',),
    "$x = 'a'; Write-Host (Get-Variable x* | ForEach-Object Value); $x = 'c'":
        ('INFO\ta',),
    "$x = 'a'; Get-Variable x; $x = 'c'":
        ('OUT\tSystem.Management.Automation.PSVariable'
         '\tSystem.Management.Automation.PSVariable',),
    '$v = 41; & { $v++; Write-Host $v }; Write-Host $v':
        ('INFO\t42', 'INFO\t41'),
    "$i = 0; $null = [int]::TryParse('42', [ref]$script:i); Write-Host $i":
        ('INFO\t42',),
    "$env:z = '7'; $ok = [int]::TryParse('42', [ref]$env:z); Write-Host $env:z":
        ('INFO\t7',),
    '% { Write-Host 1 }':
        ('INFO\t1',),
    "$x = 'a'; $c = '$script:x = \"b\"'; function f { iex $c }; f; Write-Host $x":
        ('INFO\tb',),
    "$x = 'a'; &('i' + 'ex') '$x = \"b\"'; Write-Host $x":
        ('INFO\tb',),
    "& { $env:z = 'set' }; Write-Host $env:z":
        ('INFO\tset',),
    "$n = 'script:q'; function g($p = (Set-Variable $n 'v')) { }; g; Write-Host $q":
        ('INFO\tv',),
    "$v = 'a'; & ([ScriptBlock]::Create('$v + \"b\"')); Write-Output (1 + 1)":
        ('OUT\tSystem.String\tab', 'OUT\tSystem.Int32\t2'),
    "$v = 'a'; & ([ScriptBlock]::Create('$v = \"b\"')); Write-Output $v; Write-Output (1 + 1)":
        ('OUT\tSystem.String\ta', 'OUT\tSystem.Int32\t2'),
    "$v = 'a'; . ([ScriptBlock]::Create('$v = \"b\"')); Write-Output $v; Write-Output (1 + 1)":
        ('OUT\tSystem.String\tb', 'OUT\tSystem.Int32\t2'),
    "Get-Item nope -e Stop; Write-Host 'after'":
        ('INFO\tafter',),
    "Get-Item nope -errora Stop; Write-Host 'after'":
        ('THROW\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand',),
    "Get-Item nope -ErrorAction S; Write-Host 'after'": (
        'ERROR\tCannotConvertArgumentNoMessage,Microsoft.PowerShell.Commands.GetItemCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'INFO\tafter',
    ),
    "& { trap { break }; [int]'a' }; Write-Host 'after'":
        ('THROW\tInvalidCastFromStringToInteger',),
    "trap { continue }; & { trap { break }; [int]'a' }; Write-Host 'after'":
        ('INFO\tafter',),
    "trap { continue }; iex 'throw 1'; Write-Host 'after'":
        ('INFO\tafter',),
    "trap { continue }; $s = { throw 'x' }; [int]'a'; Write-Host 'after'":
        ('INFO\tafter',),
    "New-Variable ErrorActionPreference Stop -Force; trap { continue }; [int]'a'; Write-Host "
    "'after'":
        ('INFO\tafter',),
    "$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'; trap { continue }; Get-Item nope; "
    "Write-Host 'after'":
        ('INFO\tafter',),
    "function Raise { throw 'e' }; function Wrap { trap { continue }; Raise; Write-Host 'in' "
    "}; Wrap; Write-Host 'after'":
        ('INFO\tin', 'INFO\tafter'),
    "trap { continue }; Write-Host (Get-Item nope -ErrorAction Stop); Write-Host 'after'; "
    "Write-Output (1 + 1)":
        ('INFO\tafter', 'OUT\tSystem.Int32\t2'),
    "Write-Host (Get-Item nope -ErrorAction Stop); Write-Host 'after'; Write-Output (1 + 1)":
        ('THROW\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand',),
    "trap { continue }; Write-Host (Get-Item nope -ErrorAction Continue); Write-Host 'after'; "
    "Write-Output (1 + 1)": (
        'ERROR\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand'
        '\tSystem.Management.Automation.ItemNotFoundException',
        'INFO\t',
        'INFO\tafter',
        'OUT\tSystem.Int32\t2',
    ),
    "Write-Host (Get-Item nope -ErrorAction Continue); Write-Host 'after'; Write-Output (1 + 1)": (
        'ERROR\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand'
        '\tSystem.Management.Automation.ItemNotFoundException',
        'INFO\t',
        'INFO\tafter',
        'OUT\tSystem.Int32\t2',
    ),
    "$ErrorActionPreference = 'Stop'; Write-Host (Get-Item nope); Write-Host 'after'; "
    "Write-Output (1 + 1)":
        ('THROW\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand',),
    "$ErrorActionPreference = 'Stop'; Write-Host ([int]'a'); Write-Host 'after'; Write-Output (1 + 1)":
        ('THROW\tInvalidCastFromStringToInteger',),
    'Get-Item nope -ErrorAction SilentlyContinue | Write-Host; Write-Host $?; Write-Output (1 + 1)':
        ('INFO\tFalse', 'OUT\tSystem.Int32\t2'),
    corpus.CAST_AFTER_A_REPOINTED_ACCELERATOR:
        ('INFO\t50',),
    corpus.CAST_TO_AN_ACCELERATOR_A_PAYLOAD_ADDED:
        ('INFO\t455',),
    corpus.CAST_OF_A_CONSTANT_AFTER_A_PLANTED_CONVERTER:
        ('INFO\t50',),
    corpus.CAST_OF_A_VALUE_AFTER_A_PLANTED_CONVERTER: (
        'ERROR\tnullToObjectInvalidCast\tSystem.Management.Automation.RuntimeException',
        'INFO\t',
        'OUT\tSystem.Int32\t2',
    ),
    "$s = 'a’’b'; Write-Output $s":
        ('OUT\tSystem.String\ta’b',),
    "$s = 'a’'b'; Write-Output $s":
        ("OUT\tSystem.String\ta'b",),
    '$s = "a””b"; Write-Output $s':
        ('OUT\tSystem.String\ta”b',),
    '$s = "a`“b"; Write-Output $s':
        ('OUT\tSystem.String\ta“b',),
    '$s = "`e"; Write-Output ($s -eq \'e\')':
        ('OUT\tSystem.Boolean\tTrue',),
    '$s = "`u{41}"; Write-Output $s':
        ('OUT\tSystem.String\tu{41}',),
    "$s = 'a‘‘b‚‚c‛‛d'; Write-Output $s":
        ('OUT\tSystem.String\ta‘b‚c‛d',),
    '$s = "a““b„„c"; Write-Output $s':
        ('OUT\tSystem.String\ta“b„c',),
    "$s = '\x1bx'; Write-Output ([int]$s[0])":
        ('OUT\tSystem.Int32\t27',),
    "W'rite-Outpu't 'x'":
        ('OUT\tSystem.String\tx',),
    "Write-Outp`ut 'x'":
        ('OUT\tSystem.String\tx',),
}

#: What the host's own command tables hold, measured. The tables in `refinery.lib.scripts.ps1.data`
#: are a capture of these that has been edited by hand since, and an alias the host does not bind is
#: not a harmless surplus: nothing in ordinary name lookup beats an alias, so such an entry takes a
#: name away from the function or the retry that 5.1 would have given it.
#:
#: `ItemNotFoundException` from `Get-Alias` is the host reporting that it binds no such alias, and
#: `iex` beside it is what tells that apart from a measurement that found nothing at all.
#:
#: These are deliberately left out of the deobfuscation differential, which the rest of the
#: executable corpus is quantified over. A probe of the command tables is not a script whose meaning
#: is worth preserving — it is the measurement itself, and rewriting `gcim` to `Get-CimInstance`,
#: which is correct, would make it measure a different thing and report the rewrite as a defect.
#: What `Get-Alias` writes for a name the host binds no alias for, and what `Get-Command` writes for
#: a name it has no command of. Written once rather than at each name, so that a name whose measured
#: answer differs from its neighbours' differs visibly.
_NO_SUCH_ALIAS = (
    'ERROR\tItemNotFoundException,Microsoft.PowerShell.Commands.GetAliasCommand'
    '\tSystem.Management.Automation.ItemNotFoundException',
)
_NO_SUCH_COMMAND = (
    'ERROR\tCommandNotFoundException,Microsoft.PowerShell.Commands.GetCommandCommand'
    '\tSystem.Management.Automation.CommandNotFoundException',
)

TABLE_TRANSCRIPTS: dict[str, tuple[str, ...]] = {
    'Get-Alias iex':
        ('OUT\tSystem.Management.Automation.AliasInfo\tiex',),
    'Get-Alias item': _NO_SUCH_ALIAS,
    'Get-Alias member': _NO_SUCH_ALIAS,
    'Get-Alias variable': _NO_SUCH_ALIAS,
    'Get-Alias childitem': _NO_SUCH_ALIAS,
    'Get-Alias gerr': _NO_SUCH_ALIAS,
    'Get-Alias fhx': _NO_SUCH_ALIAS,
    'Get-Command Get-Item':
        ('OUT\tSystem.Management.Automation.CmdletInfo\tGet-Item',),
    'Get-Command Get-Member':
        ('OUT\tSystem.Management.Automation.CmdletInfo\tGet-Member',),
    'Get-Command Get-Variable':
        ('OUT\tSystem.Management.Automation.CmdletInfo\tGet-Variable',),
    'Get-Command Get-ChildItem':
        ('OUT\tSystem.Management.Automation.CmdletInfo\tGet-ChildItem',),
    'Get-Command Get-Error': _NO_SUCH_COMMAND,
    'Get-Command Format-Hex': _NO_SUCH_COMMAND,
    '(Get-Command help).CommandType':
        ('OUT\tSystem.Management.Automation.CommandTypes\tFunction',),
    '(Get-Command gcim -ErrorAction SilentlyContinue).CommandType':
        ('OUT\tSystem.Management.Automation.CommandTypes\tAlias',),
    '(Get-Command ???t?).Name':
        ('OUT\tSystem.String\twrite',),
    "(Get-Command 'wr?te').Name":
        ('OUT\tSystem.String\twrite',),
    '(Get-Command WRITE).Name':
        ('OUT\tSystem.String\twrite',),
    '(Get-Command Get-Item).Name':
        ('OUT\tSystem.String\tGet-Item',),
    "(Get-Command 'Get-Ite?').Name":
        ('OUT\tSystem.String\tGet-Item',),
    "(Get-Command 'mor?').Name":
        ('OUT\tSystem.String\tmore',),
    "(Get-Command 'mkdi?').Name":
        ('OUT\tSystem.String\tmkdir',),
    "(Get-Command 'a?').Name": (
        'OUT\tSystem.String\tac',
        'OUT\tSystem.String\tA:',
    ),
    "(Get-Command 'hel?*').Name": (
        'OUT\tSystem.String\thelp',
        'OUT\tSystem.String\thelp.exe',
        'OUT\tSystem.String\tHelpPane.exe',
    ),
    "(Get-Command '[!x]rite').Name":
        ('OUT\t\t<null>',),
    "(Get-Command 'wr[i]te').Name":
        ('OUT\tSystem.String\twrite',),
    "(Get-Command 'w`rite').Name":
        ('OUT\tSystem.String\twrite',),
    "(Get-Command -Name 'wr?te').Name":
        ('OUT\tSystem.String\twrite',),
    "(Get-Command -Name 'wr?te' -CommandType Alias).Name":
        ('OUT\tSystem.String\twrite',),
    "(Get-Command -N 'wr?te').Name": (
        'ERROR\tAmbiguousParameter,Microsoft.PowerShell.Commands.GetCommandCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
    ),
    "(Get-Command -Na 'wr?te').Name":
        ('OUT\tSystem.String\twrite',),
    '(Get-Command where).Name':
        ('OUT\tSystem.String\twhere',),
    "(Get-Command 'wh?re').Name":
        ('OUT\tSystem.String\twhere',),
    "(Get-Command 'wh?re.exe').Name":
        ('OUT\tSystem.String\twhere.exe',),
    "Get-Command 'New-Object'":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    "$c = Get-Command 'New-Object'; $c.CommandType":
        ('OUT\tSystem.Management.Automation.CommandTypes\tCmdlet',),
    "('mkdir' | Get-Command).Name":
        ('OUT\tSystem.String\tmkdir',),
    "& (gcm 'write') 'a'":
        ('OUT\tSystem.String\ta',),
    "& (gcm 'wr?te') 'a'":
        ('OUT\tSystem.String\ta',),
    "& (gcm 'zzq')": (
        'ERROR\tCommandNotFoundException,Microsoft.PowerShell.Commands.GetCommandCommand'
        '\tSystem.Management.Automation.CommandNotFoundException',
        'ERROR\tBadExpression\tSystem.Management.Automation.RuntimeException',
    ),
    "& 'zzq'":
        ('ERROR\tCommandNotFoundException\tSystem.Management.Automation.CommandNotFoundException',),
    "$Null = (Get-Command 'zz]x').Name": (),
    "$Null = (Get-Command 'zz[q]x').Name": (),
    "$Null = (Get-Command 'wr`?te').Name": (
        'ERROR\tCommandNotFoundException,Microsoft.PowerShell.Commands.GetCommandCommand'
        '\tSystem.Management.Automation.CommandNotFoundException',
    ),
    "$Null = (Get-Command '[zz').Name": (
        'ERROR\tRuntimeException,Microsoft.PowerShell.Commands.GetCommandCommand'
        '\tSystem.Management.Automation.WildcardPatternException',
    ),
    "$Null = Get-Command 'zzq*'": (),
    "(Get-Command | Where-Object { $_.Name -ilike 'wr?te' }).Name":
        ('OUT\t\t<null>',),
    "(Get-Command | Where-Object { $_.Name -ilike '*w-*ct' }).Name":
        ('OUT\tSystem.String\tNew-Object',),
    "(Get-Command | Where-Object { $_.Name -clike 'new-o*' }).Name":
        ('OUT\t\t<null>',),
    "(Get-Command | Where-Object { $_.Name -clike 'New-O*' }).Name":
        ('OUT\tSystem.String\tNew-Object',),
    "(Get-Command | Where-Object { $_.Name -like 'mkdi?' }).Name":
        ('OUT\tSystem.String\tmkdir',),
    "Write-Output (Get-Command | Where-Object { $_.Name -ilike 'A?' }).Name":
        ('OUT\tSystem.String\tA:',),
    "(Get-Command | Where-Object { $_.Name -eq 'iex' }).Name":
        ('OUT\t\t<null>',),
    "(Get-Command | Where-Object { $_.Name -eq 'gcim' }).Name":
        ('OUT\t\t<null>',),
    "$c = Get-Command | Where-Object { $_.Name -ilike '*w-*ct' }; $c.CommandType":
        ('OUT\tSystem.Management.Automation.CommandTypes\tCmdlet',),
    "(Get-Command set-* | Where-Object { $_.Name -ilike 'g*t-item' }).Name":
        ('OUT\t\t<null>',),
    "('set-*' | Get-Command | Where-Object { $_.Name -ilike 'g*t-item' }).Name":
        ('OUT\t\t<null>',),
    "('wrnte' | Get-Command | Where-Object { $_.Name -ilike 'mkdi?' }).Name": (
        'ERROR\tCommandNotFoundException,Microsoft.PowerShell.Commands.GetCommandCommand'
        '\tSystem.Management.Automation.CommandNotFoundException',
        'OUT\t\t<null>',
    ),
    "$ExecutionContext.InvokeCommand.GetCommandName('wr?te', $true, $true)":
        ('OUT\tSystem.String\twrite',),
    "$ExecutionContext.InvokeCommand.GetCommandName('???t?', $true, $true)":
        ('OUT\tSystem.String\twrite',),
    "$ExecutionContext.InvokeCommand.GetCommandName('a?', $true, $true)": (
        'OUT\tSystem.String\tac',
        'OUT\tSystem.String\tA:',
    ),
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)":
        ('OUT\tSystem.String\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $false)":
        ('OUT\tSystem.String\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $false, $true)": (),
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', '0', $true)":
        ('OUT\tSystem.String\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', 0, $true)": (),
    "$ExecutionContext.InvokeCommand.GetCommandName('New-Object', $false, $true)":
        ('OUT\tSystem.String\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCommandName('New-Object', $true, $true)":
        ('OUT\tSystem.String\tNew-Object',),
    "$ExecutionContext.SessionState.InvokeCommand.GetCommandName('*w-*ct', $true, $true)":
        ('OUT\tSystem.String\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCmdlets.Invoke('*w-*ct')":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCmdlet('New-Object')":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCmdlet('New-Obj*')":
        ('OUT\t\t<null>',),
    "$ExecutionContext.InvokeCommand.GetCommand('*w-*ct', 'Cmdlet')":
        ('OUT\t\t<null>',),
    "$ExecutionContext.InvokeCommand.GetCommand('*w-*ct', 'All')":
        ('OUT\t\t<null>',),
    "$ExecutionContext.InvokeCommand.GetCommand('New-Object', 'Cmdlet')":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    "$ExecutionContext.InvokeCommand.GetCommand('write', 'Cmdlet')":
        ('OUT\t\t<null>',),
    "$ExecutionContext.InvokeCommand.GetCommand('write', 'All')":
        ('OUT\tSystem.Management.Automation.AliasInfo\twrite',),
    "$c = $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct'); $c.CommandType":
        ('OUT\tSystem.Management.Automation.CommandTypes\tCmdlet',),
    "$c = $ExecutionContext.InvokeCommand.GetCmdlet('New-Object'); $c.CommandType":
        ('OUT\tSystem.Management.Automation.CommandTypes\tCmdlet',),
    "$c = $ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true); $c.GetType().Name":
        ('OUT\tSystem.String\tList`1',),
    "Write-Output $ExecutionContext.InvokeCommand.GetCmdlet('New-Object').Name":
        ('OUT\tSystem.String\tNew-Object',),
    "Write-Output $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct').Name":
        ('OUT\tSystem.String\tNew-Object',),
    "& ($ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')) Net.WebClient | ForEach-Object { $_.GetType().Name }":
        ('OUT\tSystem.String\tWebClient',),
    ". ($ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')) Net.WebClient | ForEach-Object { $_.GetType().Name }":
        ('OUT\tSystem.String\tWebClient',),
    "& ($ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)) Net.WebClient | "
    'ForEach-Object { $_.GetType().Name }':
        ('OUT\tSystem.String\tWebClient',),
    "$ExecutionContext.InvokeCommand.GetCmdlet($ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true))":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    "& ($ExecutionContext.InvokeCommand.GetCmdlet($ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', 1, 1))) "
    'Net.WebClient | ForEach-Object { $_.GetType().Name }':
        ('OUT\tSystem.String\tWebClient',),
    "function New-Objectx {}; $ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)":
        ('OUT\tSystem.String\tNew-Object',),
    "function New-Objectx {}; $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    "function zzNew-Object {}; $ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)": (
        'OUT\tSystem.String\tzzNew-Object',
        'OUT\tSystem.String\tNew-Object',
    ),
    "function zzNew-Object {}; $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')":
        ('OUT\tSystem.Management.Automation.CmdletInfo\tNew-Object',),
    'function wrnte {}; (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "function wrnte {}; Write-Output (Get-Command 'wrn`te').Name":
        ('OUT\tSystem.String\twrnte',),
    'Set-Alias wrnte Get-Date; (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "function Get-Command {}; (gcm 'wr?te').Name":
        ('OUT\t\t<null>',),
    "function Get-Command { 'x' }; & (gcm 'write') 'a'":
        ('ERROR\tCommandNotFoundException\tSystem.Management.Automation.CommandNotFoundException',),
    'function gcm {}; (gcm ???t?).Name':
        ('OUT\tSystem.String\twrite',),
    "class C {}; (Get-Command 'wr?te').Name":
        ('OUT\tSystem.String\twrite',),
    "$p = 'function:' + 'wrnte'; Set-Item $p { 1 }; (Get-Command ???t?).Name": (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    'Set-Item -Path function:wrnte -Value { 1 }; Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    'Set-Item function:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    'New-Item -Path function: -Name wrnte -Value { 1 } | Out-Null; Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$a = @('functi','on:wr','nte'); $p = $a -join ''; Set-Content $p { 1 }; Write-Output (Get-Command ???t?).Name": (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "function wrnte {}; $a = @('functi','on:wr','nte'); $p = $a -join ''; Clear-Content $p; "
    'Write-Output (Get-Command ???t?).Name': (
        'ERROR\tNotSupported,Microsoft.PowerShell.Commands.ClearContentCommand'
        '\tSystem.Management.Automation.PSNotSupportedException',
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$a = @('ali','as:wr','nte'); $p = $a -join ''; Set-Content $p 'Get-Date'; Write-Output (Get-Command ???t?).Name": (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "'function:wrnte' | New-Item -Value { 1 } | Out-Null; Write-Output (Get-Command ???t?).Name": (
        'ERROR\tInputObjectNotBound,Microsoft.PowerShell.Commands.NewItemCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'OUT\tSystem.String\twrite',
    ),
    "$a = @('functi','on:wr','nte'); $p = $a -join ''; $p | Set-Item -Value { 1 }; "
    'Write-Output (Get-Command ???t?).Name': (
        'ERROR\tInputObjectNotBound,Microsoft.PowerShell.Commands.SetItemCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'OUT\tSystem.String\twrite',
    ),
    "function x {}; $a = @('functi','on:x'); $p = $a -join ''; Get-Item $p | Rename-Item -NewName wrnte; "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    '$x = Get-Item function:more; Write-Output (Get-Command ???t?).Name':
        ('OUT\tSystem.String\twrite',),
    "$a = @('wr','nte'); New-Alias -Name ($a -join '') -Value Get-Date; Write-Output (Get-Command ???t?).Name": (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "New-PSDrive Q Function '' | Out-Null; Set-Item Q:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name": (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "New-PSDrive -Name Q -PSProvider Function -Root '' | Out-Null; Set-Item Q:\\wrnte { 1 }; "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "New-PSDrive -Name Q -PSProvider Alias -Root '' | Out-Null; Set-Item Q:\\wrnte Get-Date; "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "New-PSDrive -Name Q -PSProvider Microsoft.PowerShell.Core\\Function -Root '' | Out-Null; "
    'Set-Item Q:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$ExecutionContext.SessionState.Drive.New((New-Object Management.Automation.PSDriveInfo('Q', $ExecutionContext.SessionState.Provider.GetOne('Function'), '', '', $null)), 'global') | "
    'Out-Null; Set-Item Q:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    'Set-Location function:; Set-Item wrnte { 1 }; Set-Location C:\\; Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$a = @('func','tion:'); Set-Location ($a -join ''); Set-Item wrnte { 1 }; Set-Location C:\\; "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$a = @('func','tion:'); Push-Location ($a -join ''); Set-Item wrnte { 1 }; Pop-Location; "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$a = @('func','tion:'); $ExecutionContext.SessionState.Path.SetLocation($a -join '') | Out-Null; "
    'Set-Item wrnte { 1 }; Set-Location C:\\; Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$ExecutionContext.InvokeProvider.Item.New('function:', 'wrnte', 'Function', { 1 }) | Out-Null; "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$ExecutionContext.SessionState.InvokeProvider.Item.Set('function:wrnte', { 1 }); "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.Management.Automation.FunctionInfo\twrnte',
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$s = $ExecutionContext.SessionState; $s.InvokeProvider.Item.Set('function:wrnte', { 1 }); "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.Management.Automation.FunctionInfo\twrnte',
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$ExecutionContext.SessionState.PSVariable.Set('function:wrnte', { 1 }); Write-Output (Get-Command ???t?).Name": (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "$a = @('function:wr','nte'); $ExecutionContext.SessionState.PSVariable.Set(($a -join ''), { 1 }); "
    'Write-Output (Get-Command ???t?).Name': (
        'OUT\tSystem.String\twrite',
        'OUT\tSystem.String\twrnte',
    ),
    "Set-Variable -Name 'function:wrnte' -Value { 1 }; Write-Output (Get-Command ???t?).Name":
        ('OUT\tSystem.String\twrite',),
    "[runspace]::DefaultRunspace.SessionStateProxy.SetVariable('function:wrnte', { 1 }); "
    'Write-Output (Get-Command ???t?).Name': (
        'ERROR\tPSInvalidOperationException\tSystem.Management.Automation.MethodInvocationException',
        'OUT\tSystem.String\twrite',
    ),
    "$ExecutionContext.InvokeProvider.Item.Set('function:Get-Command', { 'x' }); "
    "Write-Output (Get-Command 'write').Name": (
        'OUT\tSystem.Management.Automation.FunctionInfo\tGet-Command',
        'OUT\t\t<null>',
    ),
    "([string] | Get-Member -Static | Where-Object { $_.Name -ilike 'Conc?t' }).Name":
        ('OUT\tSystem.String\tConcat',),
    "Write-Output ([string] | Get-Member -Static | Where-Object { $_.Name -ilike 'Emp*' }).Name":
        ('OUT\tSystem.String\tEmpty',),
    "Write-Output ([string] | Get-Member -Static | Where-Object { $_.Name -ilike 'ne?' }).Name":
        ('OUT\tSystem.String\tnew',),
    "Write-Output ([string] | Get-Member -Static -MemberType Method | Where-Object { $_.Name -ilike 'Conc?t' }).Name":
        ('OUT\tSystem.String\tConcat',),
    "Write-Output ([datetime] | Get-Member -Static | Where-Object { $_.Name -ilike 'MaxV*' }).Name":
        ('OUT\tSystem.String\tMaxValue',),
    "([string] | Get-Member | Where-Object { $_.Name -ilike 'GetMeth*s' }).Name":
        ('OUT\tSystem.String\tGetMethods',),
    "([string].psobject.Methods | Where-Object { $_.Name -ilike 'GetMeth*s' }).Name":
        ('OUT\tSystem.String\tGetMethods',),
    "([string].psobject.Properties | Where-Object { $_.Name -ilike 'FullN*' }).Name":
        ('OUT\tSystem.String\tFullName',),
    "('abc' | Get-Member | Where-Object { $_.Name -ilike 'Conc?t' }).Name":
        ('OUT\t\t<null>',),
    "('abc' | Get-Member | Where-Object { $_.Name -ilike 'ToUpperI*' }).Name":
        ('OUT\tSystem.String\tToUpperInvariant',),
    "Write-Output ('abc' | Get-Member | Where-Object { $_.Name -ilike 'Char*' }).Name":
        ('OUT\tSystem.String\tChars',),
    "('abc' | Get-Member -Static | Where-Object { $_.Name -ilike 'Conc?t' }).Name":
        ('OUT\tSystem.String\tConcat',),
    "Write-Output ('abc' | Get-Member -Static:$false | Where-Object { $_.Name -ilike 'Conc?t' }).Name":
        ('OUT\t\t<null>',),
    "Write-Output (Get-Member -I 'abc' -S | Where-Object { $_.Name -ilike 'Conc?t' }).Name":
        ('OUT\tSystem.String\tConcat',),
    "('abc' | Get-Member -MemberType Property | Where-Object { $_.Name -ilike 'Clo?e' }).Name":
        ('OUT\t\t<null>',),
    "Write-Output ('abc' | Get-Member -MemberType Property | Where-Object { $_.Name -ilike 'Ch*' }).Name":
        ('OUT\t\t<null>',),
    "Write-Output ('abc' | Get-Member -MemberType Method | Where-Object { $_.Name -ilike 'Clo?e' }).Name":
        ('OUT\tSystem.String\tClone',),
    "Write-Output ('abc' | Get-Member -M Method | Where-Object { $_.Name -ilike 'Clo?e' }).Name":
        ('OUT\tSystem.String\tClone',),
    "Write-Output ('abc' | Get-Member -Type Method | Where-Object { $_.Name -ilike 'Clo?e' }).Name":
        ('OUT\tSystem.String\tClone',),
    "Write-Output ('abc' | Get-Member -MemberType Methods | Where-Object { $_.Name -ilike 'Clo?e' }).Name":
        ('OUT\tSystem.String\tClone',),
    "Write-Output ('abc' | Get-Member -MemberType 'Method, Property' | Where-Object { $_.Name -ilike 'Clo?e' }).Name": (
        'ERROR\tCannotConvertArgumentNoMessage,Microsoft.PowerShell.Commands.GetMemberCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
    ),
    "Write-Output ('abc' | Get-Member -View Base | Where-Object { $_.Name -ilike 'Clo?e' }).Name":
        ('OUT\tSystem.String\tClone',),
    "('abc' | Get-Member -Force | Where-Object { $_.Name -ilike 'get_Len*' }).Name":
        ('OUT\tSystem.String\tget_Length',),
    "('abc'.psobject.Methods | Where-Object { $_.Name -ilike 'Conc?t' }).Name":
        ('OUT\t\t<null>',),
    "Write-Output ('abc'.psobject.Methods | Where-Object { $_.Name -ilike 'get_Len*' }).Name":
        ('OUT\tSystem.String\tget_Length',),
    "('abc'.psobject.Properties | Where-Object { $_.Name -ilike 'Len*' }).Name":
        ('OUT\tSystem.String\tLength',),
    "Write-Output ('abc'.psobject.Properties | Where-Object { $_.Name -ilike 'Ch*' }).Name":
        ('OUT\t\t<null>',),
    "Write-Output (@{a = 1}.psobject.Properties | Where-Object { $_.Name -ilike 'Ite?' }).Name":
        ('OUT\t\t<null>',),
    "(@('abc') | Get-Member | Where-Object { $_.Name -ilike 'Ran?' }).Name":
        ('OUT\t\t<null>',),
    "$a = @('abc'); ($a | Get-Member | Where-Object { $_.Name -ilike 'Ran?' }).Name":
        ('OUT\t\t<null>',),
    "$w = New-Object Net.WebClient; ($w | Get-Member | Where-Object { $_.Name -ilike 'Downl*g' }).Name":
        ('OUT\tSystem.String\tDownloadString',),
    '$w = New-Object Net.WebClient; ($w | Get-Member -MemberType Method | '
    "Where-Object { $_.Name -ilike 'Downl*g' }).Name":
        ('OUT\tSystem.String\tDownloadString',),
    "$w = New-Object Net.WebClient; ($w.psobject.Methods | Where-Object { $_.Name -ilike 'Downl*g' }).Name":
        ('OUT\tSystem.String\tDownloadString',),
    "$w = New-Object Net.WebClient; Write-Output ($w | Get-Member | Where-Object { $_.Name -ilike 'Dispos*' }).Name": (
        'OUT\tSystem.String\tDisposed',
        'OUT\tSystem.String\tDispose',
    ),
    '$w = New-Object Net.WebClient; Write-Output ($w.psobject.Methods | '
    "Where-Object { $_.Name -ilike '*Dispos*' }).Name": (
        'OUT\tSystem.String\tadd_Disposed',
        'OUT\tSystem.String\tremove_Disposed',
        'OUT\tSystem.String\tDispose',
    ),
    "Write-Output (Get-Date | Get-Member | Where-Object { $_.Name -ilike 'Dat*' }).Name": (
        'OUT\tSystem.String\tDate',
        'OUT\tSystem.String\tDateTime',
    ),
    "Write-Output ((Get-Date).psobject.Properties | Where-Object { $_.Name -ilike 'Dat*' }).Name": (
        'OUT\tSystem.String\tDateTime',
        'OUT\tSystem.String\tDate',
    ),
    "Write-Output (Get-Date | Get-Member -MemberType Property | Where-Object { $_.Name -ilike 'DateT*' }).Name":
        ('OUT\t\t<null>',),
    "Write-Output (Get-Date | Get-Member -MemberType ScriptProperty | Where-Object { $_.Name -ilike 'DateT*' }).Name":
        ('OUT\tSystem.String\tDateTime',),
    "Write-Output ((Get-Date).psobject.Properties | Where-Object { $_.Name -ilike 'DateT*' }).Name":
        ('OUT\tSystem.String\tDateTime',),
    "Write-Output (Get-Date | Get-Member -MemberType Method | Where-Object { $_.Name -ilike 'get_Da?' }).Name":
        ('OUT\t\t<null>',),
    "Write-Output ([datetime]::Now | Get-Member | Where-Object { $_.Name -ilike 'Displ*' }).Name":
        ('OUT\t\t<null>',),
    'Write-Output ([datetime]::Now | Get-Member -MemberType ScriptProperty | '
    "Where-Object { $_.Name -ilike 'DateT*' }).Name":
        ('OUT\tSystem.String\tDateTime',),
    "(Get-Variable '*mdr*').Name":
        ('OUT\tSystem.String\tMaximumDriveCount',),
    "Write-Output (Get-Variable 'PSHo*').Name":
        ('OUT\tSystem.String\tPSHOME',),
    "Write-Output (Get-Variable 'Shel*').Name":
        ('OUT\tSystem.String\tShellId',),
    "Write-Output (Get-Variable 'tru?').Name":
        ('OUT\tSystem.String\ttrue',),
    "Write-Output (Get-Variable 'Thi?').Name":
        ('OUT\t\t<null>',),
    "Write-Output (Get-Variable 'Matc*').Name":
        ('OUT\t\t<null>',),
    "'a' -match 'a' | Out-Null; Write-Output (Get-Variable 'Matc*').Name":
        ('OUT\tSystem.String\tMatches',),
    "foreach ($i in 1) { Write-Output (Get-Variable 'fore*').Name }":
        ('OUT\tSystem.String\tforeach',),
    "1 | ForEach-Object { Write-Output (Get-Variable 'PSIt*').Name }":
        ('OUT\tSystem.String\tPSItem',),
    "Write-Output (Get-Variable 'LASTE*').Name":
        ('OUT\t\t<null>',),
    "Write-Output (Get-Variable 'OF?').Name":
        ('OUT\t\t<null>',),
    "Write-Output (Get-Item 'Variable:Matc*').Value":
        ('OUT\t\t<null>',),
    "Write-Output (Get-Item 'Variable:ForE*').Value":
        ('OUT\t\t<null>',),
    "Write-Output (Get-Variable 'E*t' -ValueOnly).GetType().Name":
        ('OUT\tSystem.String\tEngineIntrinsics',),
    "$Et = 5; Write-Output (Get-Variable 'E*t').Name": (
        'OUT\tSystem.String\tEt',
        'OUT\tSystem.String\tExecutionContext',
    ),
    "Write-Output (Get-Item 'Variable:E*t').Value.GetType().Name; $Et = 5":
        ('OUT\tSystem.String\tEngineIntrinsics',),
    "function f { $Et = 5 }; f; Write-Output (Get-Item 'Variable:E*t').Value.GetType().Name":
        ('OUT\tSystem.String\tEngineIntrinsics',),
    "$j = Register-EngineEvent -SourceIdentifier zzq -Action { (Get-Variable 'E*t').Name }; "
    'New-Event -SourceIdentifier zzq | Out-Null; Start-Sleep -Milliseconds 500; Receive-Job $j': (
        'OUT\tSystem.String\tevent',
        'OUT\tSystem.String\tExecutionContext',
    ),
    "Write-Output (Get-Item 'Variable:HOME').Value.GetType().Name":
        ('OUT\tSystem.String\tString',),
    "Write-Output (Get-Item 'Variable:zzq').Value": (
        'ERROR\tPathNotFound,Microsoft.PowerShell.Commands.GetItemCommand'
        '\tSystem.Management.Automation.ItemNotFoundException',
        'OUT\t\t<null>',
    ),
    'Write-Output (Get-Variable zzq -ValueOnly)': (
        'ERROR\tVariableNotFound,Microsoft.PowerShell.Commands.GetVariableCommand'
        '\tSystem.Management.Automation.ItemNotFoundException',
        'OUT\t\t<null>',
    ),
    'function f { Write-Output (Get-Variable zzq -ValueOnly) }; $zzq = 1; f':
        ('OUT\tSystem.Int32\t1',),
    '$x = 1; Write-Output (Get-Variable x -Exclude x).Value':
        ('OUT\t\t<null>',),
    "$x = 1; Write-Output (Get-Item 'Variable:x' -Include y).Value":
        ('OUT\t\t<null>',),
    "$x = 1; Write-Output (Get-Variable -Name x -ErrorAction 'Stop').Value":
        ('OUT\tSystem.Int32\t1',),
    '$x = 1; Write-Output (Get-Variable x -Verbose).GetType().Name':
        ('OUT\tSystem.String\tPSVariable',),
    '$x = 1; Write-Output (Get-Variable x -ValueOnly:$false).GetType().Name':
        ('OUT\tSystem.String\tPSVariable',),
    'Set-Variable x -V 5; Write-Output $x': (
        'ERROR\tAmbiguousParameter,Microsoft.PowerShell.Commands.SetVariableCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'OUT\t\t<null>',
    ),
    'Set-Variable -N x -Va 5; Write-Output $x':
        ('OUT\tSystem.Int32\t5',),
    "$x = 1; Write-Output (Get-Item -P 'Variable:x').Value": (
        'ERROR\tAmbiguousParameter,Microsoft.PowerShell.Commands.GetItemCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
    ),
    "Set-Item -P 'Variable:x' 5; Write-Output $x": (
        'ERROR\tAmbiguousParameter,Microsoft.PowerShell.Commands.SetItemCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'OUT\t\t<null>',
    ),
    '$x = 1; Write-Output (Get-Variable -N x).Value':
        ('OUT\tSystem.Int32\t1',),
    "$x = 1; Write-Output (gi -Pa 'Variable:x').Value":
        ('OUT\tSystem.Int32\t1',),
    '$x = 1; Write-Output (Get-Variable x -S 0).Value':
        ('OUT\tSystem.Int32\t1',),
    '$x = 1; Write-Output (Get-Variable x -Bogus).Value': (
        'ERROR\tNamedParameterNotFound,Microsoft.PowerShell.Commands.GetVariableCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
    ),
    '$x = 1; Write-Output (Get-Variable x zzq -ValueOnly)': (
        'ERROR\tPositionalParameterNotFound,Microsoft.PowerShell.Commands.GetVariableCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
    ),
    "Set-Item Variable:x 'a' 'b'; Write-Output $x": (
        'ERROR\tPositionalParameterNotFound,Microsoft.PowerShell.Commands.SetItemCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'OUT\t\t<null>',
    ),
    "Set-Variable x 'a' 'b'; Write-Output $x": (
        'ERROR\tPositionalParameterNotFound,Microsoft.PowerShell.Commands.SetVariableCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'OUT\t\t<null>',
    ),
    "Write-Host 'a' 'b' -Separator '-'":
        ('INFO\ta-b',),
    "Write-Output 'a' 'b'": (
        'OUT\tSystem.String\ta',
        'OUT\tSystem.String\tb',
    ),
    "Get-Date -- -Format | Out-Null; Write-Output 'after'": (
        'ERROR\tCannotConvertArgumentNoMessage,Microsoft.PowerShell.Commands.GetDateCommand'
        '\tSystem.Management.Automation.ParameterBindingException',
        'OUT\tSystem.String\tafter',
    ),
    'function f { param([Parameter()]$a) }; f -b 1':
        ('ERROR\tNamedParameterNotFound,f\tSystem.Management.Automation.ParameterBindingException',),
    'function f { param($a) }; f -b 1': (),
}


def claimed_bindings(table: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
    """
    The entries of a command table that record the host *binding* a name, which is the half a
    subset check over a live host enforces. A binding is a transcript that only wrote output; a
    transcript carrying an error is the table recording the host *not* binding the name, and a host
    is free to contradict that by binding more than the clean set defines.
    """
    return {
        name: transcript
        for name, transcript in table.items()
        if transcript and all(line.startswith('OUT') for line in transcript)
    }


#: What 5.1 makes of a value's type and of an operation's result, measured. The unit had no place
#: to keep a type — a Char and a one-character String were the same object to it — so every belief
#: about one was written by us, and this is the table that ends that. Read the rule in
#: `corpus.TYPES` before adding an entry: two witnesses, and `Write-Host` may not be either of
#: them.
#:
#: Nothing here is a claim about the tool. It is what PowerShell does, and it is pinned so that the
#: commits which give the unit a type cannot quietly move the target they are measured against.
TYPE_TRANSCRIPTS: dict[str, tuple[str, ...]] = {
    "$t = @('a', 'b') | ForEach-Object { $_ }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Object[]\ta b',
            'OUT\tSystem.String\ta',
            'OUT\tSystem.String\tb',
        ),
    "$t = @('a', 'b') | ForEach-Object { $_ }; Write-Output ($t -join '-')":
        ('OUT\tSystem.String\ta-b',),
    "$t = @('a', 'b') | ForEach-Object { $_ }; foreach ($e in $t) { Write-Output $e }":
        (
            'OUT\tSystem.String\ta',
            'OUT\tSystem.String\tb',
        ),
    '$t = 65, 66 | ForEach-Object { [char]$_ }; Write-Output (,$t)':
        ('OUT\tSystem.Object[]\tA B',),
    '$t = 65, 66 | ForEach-Object { [char]$_ }; Write-Output $t.Count; Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Char\tA',
            'OUT\tSystem.Char\tB',
        ),
    "$t = 'a-b-c' -split '-' | ForEach-Object { $_ }; Write-Output (,$t)":
        ('OUT\tSystem.Object[]\ta b c',),
    '$t = [char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char\tA',
            'OUT\tSystem.Char\tA',
        ),
    '$t = [char[]](72, 73); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char[]\tH I',
            'OUT\tSystem.Char\tH',
            'OUT\tSystem.Char\tI',
        ),
    "Write-Output ([char[]](72, 73) -is [string]); Write-Output ('HI' -is [string])":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'ABC'[0]; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Char\tA',
            'OUT\tSystem.Char\tA',
        ),
    "$t = [char[]]'ABC'; Write-Output (,$t); Write-Output $t.Count":
        (
            'OUT\tSystem.Char[]\tA B C',
            'OUT\tSystem.Int32\t3',
        ),
    "$t = 'ABC'.ToCharArray(); Write-Output (,$t); Write-Output $t.Count":
        (
            'OUT\tSystem.Char[]\tA B C',
            'OUT\tSystem.Int32\t3',
        ),
    '$t = [byte[]]@([char]80, [char]85); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte[]\t80 85',
            'OUT\tSystem.Byte\t80',
            'OUT\tSystem.Byte\t85',
        ),
    '$t = [byte[]](80, 300); Write-Output (,$t)':
        (
            'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
            'OUT\t\t<null>',
        ),
    "$t = [byte[]]'AB'; Write-Output (,$t)":
        (
            'ERROR\tInvalidCastExceptionScalarToArray\tSystem.Management.Automation.RuntimeException',
            'OUT\t\t<null>',
        ),
    "$t = [byte[]]@('80', '85'); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte[]\t80 85',
            'OUT\tSystem.Byte\t80',
            'OUT\tSystem.Byte\t85',
        ),
    "$t = [byte[]]@('0x50'); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte[]\t80',
            'OUT\tSystem.Byte\t80',
        ),
    '$t = [char[]]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char[]\tA',
            'OUT\tSystem.Char\tA',
        ),
    '$t = [byte[]][char[]](80, 85); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte[]\t80 85',
            'OUT\tSystem.Byte\t80',
            'OUT\tSystem.Byte\t85',
        ),
    '$t = [byte[]]72; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte[]\t72',
            'OUT\tSystem.Byte\t72',
        ),
    '$t = [byte[]]$true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte[]\t1',
            'OUT\tSystem.Byte\t1',
        ),
    '$t = [byte[]]1.9; Write-Output (,$t)':
        ('OUT\tSystem.Byte[]\t2',),
    '$t = [byte[]][char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte[]\t65',
            'OUT\tSystem.Byte\t65',
        ),
    '$t = [byte[]]$null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\t\t<null>',
            'OUT\t\t<null>',
        ),
    '$t = [char[]]$true; Write-Output (,$t); Write-Output $t':
        (
            'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
            'OUT\t\t<null>',
            'OUT\t\t<null>',
        ),
    '$t = [char[]]1.9; Write-Output (,$t)':
        (
            'ERROR\tInvalidCastExceptionScalarToArray\tSystem.Management.Automation.RuntimeException',
            'OUT\t\t<null>',
        ),
    '$t = [char[]]$null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\t\t<null>',
            'OUT\t\t<null>',
        ),
    '$t = [char[]]1.5; Write-Output (,$t)':
        (
            'ERROR\tInvalidCastExceptionScalarToArray\tSystem.Management.Automation.RuntimeException',
            'OUT\t\t<null>',
        ),
    "$t = [byte[]]'80'; Write-Output (,$t)":
        ('OUT\tSystem.Byte[]\t80',),
    "$t = [byte[]]'A'; Write-Output (,$t)":
        (
            'ERROR\tInvalidCastExceptionScalarToArray\tSystem.Management.Automation.RuntimeException',
            'OUT\t\t<null>',
        ),
    '$t = [byte[]]@($null); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte[]\t0',
            'OUT\tSystem.Byte\t0',
        ),
    "$t = [byte[]]@('AB'); Write-Output (,$t)":
        (
            'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
            'OUT\t\t<null>',
        ),
    '$t = [char[]][char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char[]\tA',
            'OUT\tSystem.Char\tA',
        ),
    '$t = [byte[]][byte]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte[]\t65',
            'OUT\tSystem.Byte\t65',
        ),
    "Write-Output ('x' -replace 'x', [char]65); Write-Output ('x' -replace 'x', 'A')":
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    "Write-Output ([char]114 + [char]53); Write-Output ('r' + '5')":
        (
            'OUT\tSystem.String\tr5',
            'OUT\tSystem.String\tr5',
        ),
    "Write-Output ([char]65 + 1); Write-Output ('A' + 1)":
        (
            'OUT\tSystem.String\tA1',
            'OUT\tSystem.String\tA1',
        ),
    "Write-Output (1 + [char]65); Write-Output (1 + 'A')": (
        'OUT\tSystem.Int32\t66',
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
    ),
    'Write-Output (([char]65) * 3)':
        ('ERROR\tNotADefinedOperationForType\tSystem.Management.Automation.RuntimeException',),
    "Write-Output ('A' * 3)":
        ('OUT\tSystem.String\tAAA',),
    "Write-Output (([char]65).ToString()); Write-Output (('A').ToString())":
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    "Write-Output ('a,b' -split [char]44); Write-Output ('a,b' -split ',')":
        (
            'OUT\tSystem.String\ta',
            'OUT\tSystem.String\tb',
            'OUT\tSystem.String\ta',
            'OUT\tSystem.String\tb',
        ),
    "Write-Output ('xyx'.Replace([char]120, [char]122)); Write-Output ('xyx'.Replace('x', 'z'))":
        (
            'OUT\tSystem.String\tzyz',
            'OUT\tSystem.String\tzyz',
        ),
    "Write-Output ('{0}' -f [char]65); Write-Output ('{0}' -f 'A')":
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    "Write-Output (([char]65, [char]66) -join ''); Write-Output (('A', 'B') -join '')":
        (
            'OUT\tSystem.String\tAB',
            'OUT\tSystem.String\tAB',
        ),
    "Write-Output ([string][char]65); Write-Output ([string]'A')":
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    '$c = [char]65; $s = \'A\'; Write-Output "$c"; Write-Output "$s"':
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    "Write-Output ([char]65 -is [char]); Write-Output ('A' -is [char])":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "Write-Output (([char]65).Length); Write-Output (('A').Length)":
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    "Write-Output (([char]65).Count); Write-Output (('A').Count)":
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    "Write-Output ([char]65 -eq 'A'); Write-Output ('A' -eq 'A')":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$c = [char]65; foreach ($e in $c) { Write-Output $e }':
        ('OUT\tSystem.Char\tA',),
    "$t = 'AB'.Count; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = (5).Count; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = (5).Length; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    "$t = 1 + 'AB'.Count; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = @(1, 2, 3).Rank; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = @(1, 2, 3).Count; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t3',
            'OUT\tSystem.Int32\t3',
        ),
    '$t = @(1, 2, 3).Length; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t3',
            'OUT\tSystem.Int32\t3',
        ),
    "$t = 'AB'.Length; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    'Write-Output ((5).PSTypeNames)':
        (
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.String\tSystem.ValueType',
            'OUT\tSystem.String\tSystem.Object',
        ),
    "Write-Output (('AB').PSTypeNames)":
        (
            'OUT\tSystem.String\tSystem.String',
            'OUT\tSystem.String\tSystem.Object',
        ),
    'Write-Output ((5).PSObject.GetType().FullName)':
        ('OUT\tSystem.String\tSystem.Management.Automation.PSObject',),
    '$t = (5).Rank; Write-Output (,$t)':
        ('OUT\t\t<null>',),
    "$t = 'AB'.Zqnope; Write-Output (,$t)":
        ('OUT\t\t<null>',),
    '$t = (5).Zqnope; Write-Output (,$t)':
        ('OUT\t\t<null>',),
    '$t = $null.Count; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$f = New-Object IO.MemoryStream; Write-Output $f.Length.GetType().FullName':
        ('OUT\tSystem.String\tSystem.Int64',),
    '$f = New-Object IO.MemoryStream; $f.Dispose(); Write-Output $f.Length':
        ('OUT\t\t<null>',),
    '$t = @(); Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = , 1; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = 0xFF; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t255',
            'OUT\tSystem.Int32\t255',
        ),
    '$s = 0xFF; $t = "$s"; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t255',
            'OUT\tSystem.String\t255',
        ),
    '$t = 0x7FFFFFFF; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2147483647',
            'OUT\tSystem.Int32\t2147483647',
        ),
    '$t = 0xFFFFFFFF; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-1',
            'OUT\tSystem.Int32\t-1',
        ),
    '$t = 0xFFFFFFFF -bxor 0x5A; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-91',
            'OUT\tSystem.Int32\t-91',
        ),
    '$t = 0xFFFFFFFFFFFFFFFF; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t-1',
            'OUT\tSystem.Int64\t-1',
        ),
    '$t = 1kb; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1024',
            'OUT\tSystem.Int32\t1024',
        ),
    '$t = 1L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t1',
            'OUT\tSystem.Int64\t1',
        ),
    '$t = 10d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10',
            'OUT\tSystem.Decimal\t10',
        ),
    '$t = 0xFFFFFFFF + 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-1',
            'OUT\tSystem.Int32\t-1',
        ),
    '$t = 0xFFFFFFFFFFFFFFFF + 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t-1',
            'OUT\tSystem.Int64\t-1',
        ),
    '$t = 1kb + 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1024',
            'OUT\tSystem.Int32\t1024',
        ),
    '$t = 1L + 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t1',
            'OUT\tSystem.Int64\t1',
        ),
    '$t = 10d + 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10',
            'OUT\tSystem.Decimal\t10',
        ),
    '$t = 2147483648; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t2147483648',
            'OUT\tSystem.Int64\t2147483648',
        ),
    '$t = 1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1.5',
            'OUT\tSystem.Double\t1.5',
        ),
    '$t = -0.0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t0',
            'OUT\tSystem.Double\t0',
        ),
    '$t = 1e3; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1000',
            'OUT\tSystem.Double\t1000',
        ),
    '$t = 4gb; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t4294967296',
            'OUT\tSystem.Int64\t4294967296',
        ),
    '$t = 1.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.5',
            'OUT\tSystem.Decimal\t1.5',
        ),
    '$t = 10D; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10',
            'OUT\tSystem.Decimal\t10',
        ),
    '$t = 1l; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t1',
            'OUT\tSystem.Int64\t1',
        ),
    '$t = 0xFFL; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t255',
            'OUT\tSystem.Int64\t255',
        ),
    '$t = 0x100000000; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t4294967296',
            'OUT\tSystem.Int64\t4294967296',
        ),
    '$t = 0x7FFFFFFFFFFFFFFF; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t9223372036854775807',
            'OUT\tSystem.Int64\t9223372036854775807',
        ),
    '$t = 9223372036854775807; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t9223372036854775807',
            'OUT\tSystem.Int64\t9223372036854775807',
        ),
    '$t = 9223372036854775808; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t9223372036854775808',
            'OUT\tSystem.Decimal\t9223372036854775808',
        ),
    '$t = 100000000000000000000000000000000; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1E+32',
            'OUT\tSystem.Double\t1E+32',
        ),
    '$t = 0xFFFFFFFFFFFFFFFFF; Write-Output (,$t); Write-Output $t':
        ('THROW\tParseException',),
    '$t = 007; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t7',
            'OUT\tSystem.Int32\t7',
        ),
    '$t = 0xFFFFFFFFL; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t4294967295',
            'OUT\tSystem.Int64\t4294967295',
        ),
    '$t = 1lkb; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t1024',
            'OUT\tSystem.Int64\t1024',
        ),
    '$t = 1dkb; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1024',
            'OUT\tSystem.Decimal\t1024',
        ),
    '$t = 0x0000000000000001; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = -2147483649; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t-2147483649',
            'OUT\tSystem.Int64\t-2147483649',
        ),
    '$t = 1.5L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t2',
            'OUT\tSystem.Int64\t2',
        ),
    '$t = 2.5L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t2',
            'OUT\tSystem.Int64\t2',
        ),
    '$t = -(2147483648); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t-2147483648',
            'OUT\tSystem.Int64\t-2147483648',
        ),
    '$t = -(2147483647); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-2147483647',
            'OUT\tSystem.Int32\t-2147483647',
        ),
    '$t = - 2147483648; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t-2147483648',
            'OUT\tSystem.Int64\t-2147483648',
        ),
    '$t = - 2147483647; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-2147483647',
            'OUT\tSystem.Int32\t-2147483647',
        ),
    '$t = 1.5kb; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1536',
            'OUT\tSystem.Double\t1536',
        ),
    '$t = 0xFFkb; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t261120',
            'OUT\tSystem.Int32\t261120',
        ),
    '$t = 10 - $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t10',
            'OUT\tSystem.Int32\t10',
        ),
    '$t = $null + 5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    '$t = $null - 5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-5',
            'OUT\tSystem.Int32\t-5',
        ),
    '$t = 10 - $null + 3; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t13',
            'OUT\tSystem.Int32\t13',
        ),
    '$t = $null -band 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$a = $null; $b = 5; $t = $a * $b; Write-Output (,$t)':
        ('OUT\t\t<null>',),
    '$a = $null; $t = $a * 5; Write-Output (,$t)':
        ('OUT\t\t<null>',),
    '$t = $null * 1; Write-Output (,$t)':
        ('OUT\t\t<null>',),
    '$t = 1_0; Write-Output (,$t); Write-Output $t': (
        'ERROR\tCommandNotFoundException\tSystem.Management.Automation.CommandNotFoundException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = 2147483647 + 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t2147483648',
            'OUT\tSystem.Double\t2147483648',
        ),
    '$t = 512MB * 512MB; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t2.88230376151712E+17',
            'OUT\tSystem.Double\t2.88230376151712E+17',
        ),
    '$t = 9223372036854775807 + 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t9.22337203685478E+18',
            'OUT\tSystem.Double\t9.22337203685478E+18',
        ),
    '$t = [decimal]::MaxValue + 1; Write-Output (,$t); Write-Output $t': (
        'ERROR\tRuntimeException\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = 100000000000000d * 100000000000000d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10000000000000000000000000000',
            'OUT\tSystem.Decimal\t10000000000000000000000000000',
        ),
    '$t = 10000000000000000000000000000d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10000000000000000000000000000',
            'OUT\tSystem.Decimal\t10000000000000000000000000000',
        ),
    '$t = 1E+28d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10000000000000000000000000000',
            'OUT\tSystem.Decimal\t10000000000000000000000000000',
        ),
    '$t = 0.50000000000000000000000000000d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0.5000000000000000000000000000',
            'OUT\tSystem.Decimal\t0.5000000000000000000000000000',
        ),
    '$t = 0.50000000000000000000000000001d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0.5000000000000000000000000000',
            'OUT\tSystem.Decimal\t0.5000000000000000000000000000',
        ),
    '$t = 79228162514264337593543950335.00d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
        ),
    '$t = 79228162514264337593543950336d; Write-Output (,$t); Write-Output $t': (
        'THROW\tParseException',
    ),
    '$t = 9.9999999999999999999999999999d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10.000000000000000000000000000',
            'OUT\tSystem.Decimal\t10.000000000000000000000000000',
        ),
    '$t = 1d / 0.1d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10',
            'OUT\tSystem.Decimal\t10',
        ),
    '$a = 1.0000000000000000000000000000d; $t = $a * $a; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.0000000000000000000000000000',
            'OUT\tSystem.Decimal\t1.0000000000000000000000000000',
        ),
    "$t = 12 + '0xabc'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t2760',
            'OUT\tSystem.Int32\t2760',
        ),
    "$t = 16 + 'file'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = 5 + '5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t10',
            'OUT\tSystem.Int32\t10',
        ),
    "$t = '5' + 5; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\t55',
            'OUT\tSystem.String\t55',
        ),
    "$t = [int]'0x10'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t16',
            'OUT\tSystem.Int32\t16',
        ),
    '$t = -2147483647 - 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-2147483648',
            'OUT\tSystem.Int32\t-2147483648',
        ),
    '$t = -2147483648; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-2147483648',
            'OUT\tSystem.Int32\t-2147483648',
        ),
    '$t = [int64]::MaxValue * 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1.84467440737095E+19',
            'OUT\tSystem.Double\t1.84467440737095E+19',
        ),
    '$t = [double]::PositiveInfinity; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\tInfinity',
            'OUT\tSystem.Double\tInfinity',
        ),
    '$t = [double]::NaN; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.Double\tNaN',
        ),
    '$t = 10, 20, 30, 20, 10 -ne 20; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Object[]\t10 30 10',
            'OUT\tSystem.Int32\t10',
            'OUT\tSystem.Int32\t30',
            'OUT\tSystem.Int32\t10',
        ),
    '$t = 10, 20, 30 -eq 20; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Object[]\t20',
            'OUT\tSystem.Int32\t20',
        ),
    '$t = 10 -ne 20; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = [string]('a', 'b'); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta b',
            'OUT\tSystem.String\ta b',
        ),
    "$OFS = '-'; $t = [string]('a', 'b'); Write-Output $t":
        ('OUT\tSystem.String\ta-b',),
    '$OFS = \'-\'; Write-Output "$(1, 2)"':
        ('OUT\tSystem.String\t1-2',),
    '$t = ([char]65).ToUpper(); Write-Output (,$t); Write-Output $t': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = ('A').ToUpper(); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    '$t = ([char]65).Substring(0); Write-Output (,$t); Write-Output $t': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = ('A').Substring(0); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    '$t = ([char]65).ToString(); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\tA',
            'OUT\tSystem.String\tA',
        ),
    '$t = [int][char]48; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t48',
            'OUT\tSystem.Int32\t48',
        ),
    "$t = [int]'0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    "$h = @{}; $h[[char]65] = 1; $t = $h['A']; Write-Output (,$t)":
        ('OUT\t\t<null>',),
    "$h = @{}; $h['A'] = 1; $t = $h[[char]65]; Write-Output (,$t)":
        ('OUT\t\t<null>',),
    "$t = 1 + '2147483648'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int64\t2147483649',
            'OUT\tSystem.Int64\t2147483649',
        ),
    "$t = 1 + '1e3'; Write-Output (,$t); Write-Output $t":
        (
            'OUT	System.Double	1001',
            'OUT	System.Double	1001',
        ),
    "$t = 1 + '5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t6',
            'OUT\tSystem.Int32\t6',
        ),
    "$t = [double]'1,5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Double\t15',
            'OUT\tSystem.Double\t15',
        ),
    '$t = -bnot 0xFFFFFFFF; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = -bnot 0xFF; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-256',
            'OUT\tSystem.Int32\t-256',
        ),
    '$t = -bnot [byte]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-6',
            'OUT\tSystem.Int32\t-6',
        ),
    '$t = -bnot [uint32]7; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt32\t4294967288',
            'OUT\tSystem.UInt32\t4294967288',
        ),
    '$t = -bnot 1L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t-2',
            'OUT\tSystem.Int64\t-2',
        ),
    '$t = -bnot 1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-3',
            'OUT\tSystem.Int32\t-3',
        ),
    '$t = -bnot $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-1',
            'OUT\tSystem.Int32\t-1',
        ),
    "$t = -bnot '5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t-6',
            'OUT\tSystem.Int32\t-6',
        ),
    "$t = -bnot 'abc'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = -bnot [char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-66',
            'OUT\tSystem.Int32\t-66',
        ),
    '$t = -bnot $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-2',
            'OUT\tSystem.Int32\t-2',
        ),
    '$t = -bnot 10d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-11',
            'OUT\tSystem.Int32\t-11',
        ),
    '$t = -bnot 3000000000.0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt32\t1294967295',
            'OUT\tSystem.UInt32\t1294967295',
        ),
    '$t = +$null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = +$true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = +[char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t65',
            'OUT\tSystem.Int32\t65',
        ),
    '$t = +[byte]200; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t200',
            'OUT\tSystem.Int32\t200',
        ),
    '$t = +[uint16]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    '$t = +[uint32]1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt32\t1',
            'OUT\tSystem.UInt32\t1',
        ),
    '$t = +[int64]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t5',
            'OUT\tSystem.Int64\t5',
        ),
    '$t = +[single]1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1.5',
            'OUT\tSystem.Double\t1.5',
        ),
    '$t = +[decimal]1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.5',
            'OUT\tSystem.Decimal\t1.5',
        ),
    '$t = +72; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t72',
            'OUT\tSystem.Int32\t72',
        ),
    '$t = +1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1.5',
            'OUT\tSystem.Double\t1.5',
        ),
    "$t = +'80'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t80',
            'OUT\tSystem.Int32\t80',
        ),
    "$t = +'0x50'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t80',
            'OUT\tSystem.Int32\t80',
        ),
    "$t = +'1.5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Double\t1.5',
            'OUT\tSystem.Double\t1.5',
        ),
    "$t = +'1e3'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Double\t1000',
            'OUT\tSystem.Double\t1000',
        ),
    "$t = +'5L'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int64\t5',
            'OUT\tSystem.Int64\t5',
        ),
    "$t = +' 5 '; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    "$t = +'-0.0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Double\t0',
            'OUT\tSystem.Double\t0',
        ),
    "$t = +'abc'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = +'0b10'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = +@(); Write-Output (,$t)': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
    ),
    "$t = 'ab' * 0xFFFFFFFF; Write-Output (,$t); Write-Output $t": (
        'ERROR\tSystem.ArgumentOutOfRangeException\tSystem.ArgumentOutOfRangeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    'Write-Output "abc".Length':
        ('OUT\tSystem.Int32\t3',),
    "Write-Output 'abc'.Length":
        ('OUT\tSystem.Int32\t3',),
    'Write-Output 1':
        ('OUT\tSystem.Int32\t1',),
    'Write-Output -1':
        ('OUT\tSystem.String\t-1',),
    'Write-Output (-1)':
        ('OUT\tSystem.Int32\t-1',),
    'Write-Output -1.5':
        ('OUT\tSystem.String\t-1.5',),
    'Write-Output -1L':
        ('OUT\tSystem.String\t-1L',),
    '$t = @(@(1, 2)); Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = @((1, 2)); Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = @(@(1, 2), 3); Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\tSystem.Object[] 3',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = ,(1, 2); Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\tSystem.Object[]',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = (1, 2), 3; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\tSystem.Object[] 3',
            'OUT\tSystem.Int32\t2',
        ),
    "$t = 'a', 1; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Object[]\ta 1',
            'OUT\tSystem.String\ta',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = [int]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    '$t = [long]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t5',
            'OUT\tSystem.Int64\t5',
        ),
    '$t = [byte]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t5',
            'OUT\tSystem.Byte\t5',
        ),
    '$t = [byte]300; Write-Output (,$t); Write-Output $t': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [byte]-1; Write-Output (,$t); Write-Output $t': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [sbyte]-5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.SByte\t-5',
            'OUT\tSystem.SByte\t-5',
        ),
    '$t = [int16]7; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int16\t7',
            'OUT\tSystem.Int16\t7',
        ),
    '$t = [uint16]7; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt16\t7',
            'OUT\tSystem.UInt16\t7',
        ),
    '$t = [uint32]7; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt32\t7',
            'OUT\tSystem.UInt32\t7',
        ),
    '$t = [uint64]7; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt64\t7',
            'OUT\tSystem.UInt64\t7',
        ),
    '$t = [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt64\t18446744073709551615',
            'OUT\tSystem.UInt64\t18446744073709551615',
        ),
    '$t = [int]2147483648; Write-Output (,$t); Write-Output $t': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [int]1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = [int]2.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = [int]1.4; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = [int]-1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-2',
            'OUT\tSystem.Int32\t-2',
        ),
    '$t = [long]1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t2',
            'OUT\tSystem.Int64\t2',
        ),
    '$t = [double]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t5',
            'OUT\tSystem.Double\t5',
        ),
    '$t = [decimal]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t5',
            'OUT\tSystem.Decimal\t5',
        ),
    '$t = [single]1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Single\t1.5',
            'OUT\tSystem.Single\t1.5',
        ),
    '$t = [double]1.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1.5',
            'OUT\tSystem.Double\t1.5',
        ),
    '$t = [int]10d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t10',
            'OUT\tSystem.Int32\t10',
        ),
    '$t = [char]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char\t\x00',
            'OUT\tSystem.Char\t\x00',
        ),
    '$t = [char]65535; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char\t\uffff',
            'OUT\tSystem.Char\t\uffff',
        ),
    '$t = [char]65536; Write-Output (,$t); Write-Output $t': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [char]-1; Write-Output (,$t); Write-Output $t': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [int][char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t65',
            'OUT\tSystem.Int32\t65',
        ),
    '$t = [bool]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = [bool]''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = [bool]'a'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [int]$true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = [string]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t5',
            'OUT\tSystem.String\t5',
        ),
    '$t = [string]1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.5',
            'OUT\tSystem.String\t1.5',
        ),
    '$t = [string]$true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\tTrue',
            'OUT\tSystem.String\tTrue',
        ),
    '$t = [string]10d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t10',
            'OUT\tSystem.String\t10',
        ),
    "$t = [int]'5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    "$t = [int]' 5 '; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    "$t = [int]'abc'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [int]'1e3'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t1000',
            'OUT\tSystem.Int32\t1000',
        ),
    "$t = [byte]'1e3'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [int]'1_0'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [int]'0b1010'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [int]''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    "$t = [int]'   '; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [int]'007'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t7',
            'OUT\tSystem.Int32\t7',
        ),
    "$t = [int]'.5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    "$t = [int]'5.'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    "$t = [int]'1,000'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t1000',
            'OUT\tSystem.Int32\t1000',
        ),
    "$t = [int]'1kb'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [int]'0o17'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [int]"`t`r5`n"; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    "$t = [int]'+7'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t7',
            'OUT\tSystem.Int32\t7',
        ),
    "$t = [int]'7.5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t8',
            'OUT\tSystem.Int32\t8',
        ),
    "$t = [int]'2.5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    "$t = [byte]'-1'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [byte]'0x80'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte\t128',
            'OUT\tSystem.Byte\t128',
        ),
    "$t = [sbyte]'0x80'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.SByte\t-128',
            'OUT\tSystem.SByte\t-128',
        ),
    "$t = [uint16]'0xFFFF'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.UInt16\t65535',
            'OUT\tSystem.UInt16\t65535',
        ),
    "$t = [int]'0xFFFFFFFF'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t-1',
            'OUT\tSystem.Int32\t-1',
        ),
    "$t = [byte]'0x100'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [char]'A'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Char\tA',
            'OUT\tSystem.Char\tA',
        ),
    "$t = [char]'AB'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastParseTargetInvocation\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [char]''; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastParseTargetInvocation\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [bool]'0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = [string]'foo'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tfoo',
            'OUT\tSystem.String\tfoo',
        ),
    '$t = [int]$null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = [string]$null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t',
            'OUT\tSystem.String\t',
        ),
    '$t = [bool]$null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [char]$null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char\t\x00',
            'OUT\tSystem.Char\t\x00',
        ),
    "$t = 'a' + $null; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta',
            'OUT\tSystem.String\ta',
        ),
    "$t = 'a' + $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\taTrue',
            'OUT\tSystem.String\taTrue',
        ),
    "$t = 'a' + 1.50d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta1.50',
            'OUT\tSystem.String\ta1.50',
        ),
    "$t = 'a' + 1.5; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta1.5',
            'OUT\tSystem.String\ta1.5',
        ),
    "$t = 'a' + @(1, 2); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta1 2',
            'OUT\tSystem.String\ta1 2',
        ),
    "$t = [double]'1.5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Double\t1.5',
            'OUT\tSystem.Double\t1.5',
        ),
    "$t = [Convert]::ToInt32('FFFFFFFF', 16); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t-1',
            'OUT\tSystem.Int32\t-1',
        ),
    "$t = [Convert]::ToInt32('80000000', 16); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t-2147483648',
            'OUT\tSystem.Int32\t-2147483648',
        ),
    "$t = [Convert]::ToInt32('0x10'); Write-Output (,$t); Write-Output $t": (
        'ERROR\tFormatException\tSystem.Management.Automation.MethodInvocationException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [Convert]::ToInt32('1_0'); Write-Output (,$t); Write-Output $t": (
        'ERROR\tFormatException\tSystem.Management.Automation.MethodInvocationException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [Convert]::ToInt32('7.5'); Write-Output (,$t); Write-Output $t": (
        'ERROR\tFormatException\tSystem.Management.Automation.MethodInvocationException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [Convert]::ToInt32(' 5 '); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    "$t = [Convert]::ToInt32('-10', 16); Write-Output (,$t); Write-Output $t": (
        'ERROR\tArgumentException\tSystem.Management.Automation.MethodInvocationException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [Convert]::ToInt32('017', 8); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t15',
            'OUT\tSystem.Int32\t15',
        ),
    "$t = [Convert]::ToByte('FF', 16); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte\t255',
            'OUT\tSystem.Byte\t255',
        ),
    '$t = [Convert]::ToInt64(5); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t5',
            'OUT\tSystem.Int64\t5',
        ),
    '$t = [Convert]::ToInt32(1.5); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = [Convert]::ToInt32(1.5d); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = [Convert]::ToInt32($null); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = [Convert]::ToChar(65); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char\tA',
            'OUT\tSystem.Char\tA',
        ),
    "$t = 'abc' -as [int]; Write-Output (,$t); Write-Output $t":
        (
            'OUT\t\t<null>',
            'OUT\t\t<null>',
        ),
    '$t = 5 -as [long]; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t5',
            'OUT\tSystem.Int64\t5',
        ),
    '$t = 300 -as [byte]; Write-Output (,$t); Write-Output $t':
        (
            'OUT\t\t<null>',
            'OUT\t\t<null>',
        ),
    '$a = New-Object byte[] 1; $t = $a[0]; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t0',
            'OUT\tSystem.Byte\t0',
        ),
    "$a = New-Object byte[] '0b10'; $t = $a.Count; Write-Output (,$t); Write-Output $t": (
        'ERROR\tConstructorInvokedThrowException,Microsoft.PowerShell.Commands.NewObjectCommand'
        '\tSystem.Management.Automation.MethodException',
        'OUT\tSystem.Int32\t0',
        'OUT\tSystem.Int32\t0',
    ),
    "$a = New-Object byte[] '0o10'; $t = $a.Count; Write-Output (,$t); Write-Output $t": (
        'ERROR\tConstructorInvokedThrowException,Microsoft.PowerShell.Commands.NewObjectCommand'
        '\tSystem.Management.Automation.MethodException',
        'OUT\tSystem.Int32\t0',
        'OUT\tSystem.Int32\t0',
    ),
    'function f { ,$args }; $t = f 1 2; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2',
            'OUT\tSystem.Int32\t2',
        ),
    "$a = 10, 20, 30; $t = $a['1']; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t20',
            'OUT\tSystem.Int32\t20',
        ),
    "$t = switch ('1') { 1 { 'number' } }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tnumber',
            'OUT\tSystem.String\tnumber',
        ),
    "$t = switch (1) { '1' { 'text' } }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ttext',
            'OUT\tSystem.String\ttext',
        ),
    "$t = switch ('0x10') { 16 { 'hex' } }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\t\t<null>',
            'OUT\t\t<null>',
        ),
    "$t = 'abc' -replace '(?<x>b)', '[${x}]'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta[b]c',
            'OUT\tSystem.String\ta[b]c',
        ),
    "$null = 'abc' -match '(b)'; $t = $Matches[1]; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tb',
            'OUT\tSystem.String\tb',
        ),
    "$a = 'a,b,c' -split ',', 2; $t = $a.Count; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    "$a = 'a,b,c' -split ',', 2; $t = $a[1]; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tb,c',
            'OUT\tSystem.String\tb,c',
        ),
    '$t = [string]1E20; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1E+20',
            'OUT\tSystem.String\t1E+20',
        ),
    '$t = [string]0.0000001; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1E-07',
            'OUT\tSystem.String\t1E-07',
        ),
    '$t = [string]1.5E-7; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.5E-07',
            'OUT\tSystem.String\t1.5E-07',
        ),
    '$t = 1 -ceq 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'A' -ceq 'a'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 'A' -ieq 'a'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [array]5; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t5',
            'OUT\tSystem.Int32\t1',
        ),
    '$i = 0; if ($false -and ($i++)) { }; $t = $i; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$i = 0; if ($true -or ($i++)) { }; $t = $i; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    "$a = @(0); $t = if ($a) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tno',
            'OUT\tSystem.String\tno',
        ),
    "$a = @(0, 0); $t = if ($a) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tyes',
            'OUT\tSystem.String\tyes',
        ),
    'function f { $i = 0; $i++; $i++; $i }; $t = f; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    'function f { $i = 5; ++$i; $i--; --$i; ($i++); $i }; $t = @(f); Write-Output $t.Count; '
    'foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t4',
            'OUT\tSystem.Int32\t5',
        ),
    '$i = 5; $s = "[$($i++)][$(++$i)][$(($i++))]"; Write-Output $s; Write-Output $i':
        (
            'OUT\tSystem.String\t[][][7]',
            'OUT\tSystem.Int32\t8',
        ),
    '$i = 5; $t = @($i++; ++$i; ($i--)); Write-Output $t.Count; foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t7',
        ),
    '$t = @(New-Object byte[] 2); Write-Output $t.Count; Write-Output (,$t[0])':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Byte[]\t0 0',
        ),
    'function f { New-Object byte[] 2 }; $t = @(f); Write-Output $t.Count; $u = f; Write-Output (,$u)':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Byte[]\t0 0',
        ),
    'function g { ,(1, 2) }; function zqh { g }; $t = @(zqh); Write-Output $t.Count; $u = zqh; Write-Output (,$u)':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Object[]\t1 2',
        ),
    "function f { $s = 'abc'; $s++; $s }; $t = f; Write-Output (,$t); Write-Output $t": (
        'ERROR\tOperatorRequiresNumber\tSystem.Management.Automation.RuntimeException',
        'OUT\tSystem.String\tabc',
        'OUT\tSystem.String\tabc',
    ),
    'function g { ,(1, 2) }; $t = @(g); Write-Output $t.Count; Write-Output (,$t[0])':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Object[]\t1 2',
        ),
    "$t = @('1') -contains 1; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = @(1) -contains '1'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'a*' -like 'a`*'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'ab' -like 'a`*'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 'b' -like '[!a]'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = '1_0' -band 15; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [byte]400; Write-Output (,$t); Write-Output $t': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [byte](200 * 2); Write-Output (,$t); Write-Output $t': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    'function f { $null; 1; $null }; $t = f; Write-Output $t.Count; Write-Output (,$t)':
        (
            'OUT\tSystem.Int32\t3',
            'OUT\tSystem.Object[]\t 1 ',
        ),
    "$t = 'ſ' -match 's'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 'ſ' -cmatch 's'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 2147483647 * 2147483647; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t4.61168601413242E+18',
            'OUT\tSystem.Double\t4.61168601413242E+18',
        ),
    '$t = 9223372036854775807L + 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t9.22337203685478E+18',
            'OUT\tSystem.Double\t9.22337203685478E+18',
        ),
    '$t = 9223372036854775807L - -1L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t9.22337203685478E+18',
            'OUT\tSystem.Double\t9.22337203685478E+18',
        ),
    '$t = -2147483648 - 9223372036854775807L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t-9.22337203900226E+18',
            'OUT\tSystem.Double\t-9.22337203900226E+18',
        ),
    '$t = -2147483648 % -1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = -2147483648 / -1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t2147483648',
            'OUT\tSystem.Double\t2147483648',
        ),
    '$t = 0 - [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t-1.84467440737096E+19',
            'OUT\tSystem.Double\t-1.84467440737096E+19',
        ),
    '$t = 1 + [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1.84467440737096E+19',
            'OUT\tSystem.Double\t1.84467440737096E+19',
        ),
    '$t = [uint64]18446744073709551615 + 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t1.84467440737096E+19',
            'OUT\tSystem.Double\t1.84467440737096E+19',
        ),
    '$t = -1 * [uint64]1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-1',
            'OUT\tSystem.Decimal\t-1',
        ),
    '$t = 2147483647 * [uint32]4294967295; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t9.22337203041232E+18',
            'OUT\tSystem.Double\t9.22337203041232E+18',
        ),
    '$t = -1 -band [uint32]1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt32\t1',
            'OUT\tSystem.UInt32\t1',
        ),
    '$t = 1 / [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t5.42101086242752E-20',
            'OUT\tSystem.Double\t5.42101086242752E-20',
        ),
    '$t = 0 + [char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t65',
            'OUT\tSystem.Int32\t65',
        ),
    '$t = [char]48 -band [byte]255; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t48',
            'OUT\tSystem.Int32\t48',
        ),
    '$t = [char]48 -bxor [char]48; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = 1.5 * [char]48; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t72',
            'OUT\tSystem.Double\t72',
        ),
    '$t = [char]48 - 0.0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t48',
            'OUT\tSystem.Double\t48',
        ),
    '$t = [char]65 -bxor 32; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t97',
            'OUT\tSystem.Int32\t97',
        ),
    "$t = 0 + '5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t5',
        ),
    "$t = $true + ''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    "$t = 1 + '0xFFFFFFFF'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    "$t = 1 + '1kb'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t1025',
            'OUT\tSystem.Int32\t1025',
        ),
    "$t = 1 + '1.5L'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int64\t3',
            'OUT\tSystem.Int64\t3',
        ),
    "$t = 1 + '1e400'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [decimal]::MaxValue % 1.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0',
            'OUT\tSystem.Decimal\t0',
        ),
    '$t = [decimal]::MaxValue % 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0',
            'OUT\tSystem.Decimal\t0',
        ),
    '$t = 1d + 0.1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.1',
            'OUT\tSystem.Decimal\t1.1',
        ),
    '$t = 1d - 0.1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0.9',
            'OUT\tSystem.Decimal\t0.9',
        ),
    '$t = [byte]1 -shl 4; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t16',
            'OUT\tSystem.Byte\t16',
        ),
    '$t = [byte]1 -shl -1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t0',
            'OUT\tSystem.Byte\t0',
        ),
    '$t = [single]1.5 -shl 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t4',
            'OUT\tSystem.Int32\t4',
        ),
    '$t = 1L -shl 64; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t1',
            'OUT\tSystem.Int64\t1',
        ),
    '$t = $true + 9223372036854775807L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t9.22337203685478E+18',
            'OUT\tSystem.Double\t9.22337203685478E+18',
        ),
    '$t = $null + $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -band [uint32]1; Write-Output (,$t); Write-Output $t': (
        'ERROR\tSystem.InvalidCastException\tSystem.InvalidCastException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = $true * 1.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.5',
            'OUT\tSystem.Decimal\t1.5',
        ),
    '$t = 1.5 / -0.0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t-Infinity',
            'OUT\tSystem.Double\t-Infinity',
        ),
    "$t = 'ab' * 1.5; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tabab',
            'OUT\tSystem.String\tabab',
        ),
    '$v = [single]1.5; $t = $v -shl 1; Write-Output (,$t); Write-Output $t': (
        'ERROR\tSystem.InvalidCastException\tSystem.InvalidCastException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$v = [single]1.5; $t = $v + 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t2.5',
            'OUT\tSystem.Double\t2.5',
        ),
    '$t = [single]1.5 + 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t2.5',
            'OUT\tSystem.Double\t2.5',
        ),
    '$v = $null; $t = $v -band [uint32]1; Write-Output (,$t); Write-Output $t': (
        'ERROR\tSystem.InvalidCastException\tSystem.InvalidCastException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$l = [byte]1; $r = 4; $t = $l -shl $r; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t16',
            'OUT\tSystem.Byte\t16',
        ),
    "$t = 1 + ' 7 '; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t8',
            'OUT\tSystem.Int32\t8',
        ),
    "$t = 1 + '+5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t6',
            'OUT\tSystem.Int32\t6',
        ),
    "$t = 1 + '  '; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    "$t = '5' - 1; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t4',
            'OUT\tSystem.Int32\t4',
        ),
    "$t = 1 - '5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t-4',
            'OUT\tSystem.Int32\t-4',
        ),
    "$t = '5' * 2; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\t55',
            'OUT\tSystem.String\t55',
        ),
    "$t = '10' -band 6; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    "$t = '5' / 2; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Double\t2.5',
            'OUT\tSystem.Double\t2.5',
        ),
    "$t = '1e400' + 1; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\t1e4001',
            'OUT\tSystem.String\t1e4001',
        ),
    '$t = $true + 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = 1 + $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = $true - 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = 1 - $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = $true * 2; Write-Output (,$t); Write-Output $t': (
        'ERROR\tNotADefinedOperationForType\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = 2 * $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = $true -band 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = $true + $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$t = $false + 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = $true / 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = $true + 1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t2.5',
            'OUT\tSystem.Double\t2.5',
        ),
    '$t = $true -bxor $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = @(1, 2) + @(3, 4); Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2 3 4',
            'OUT\tSystem.Int32\t4',
        ),
    '$t = @(1, 2) + 5; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2 5',
            'OUT\tSystem.Int32\t3',
        ),
    '$t = 5 + @(1, 2); Write-Output (,$t); Write-Output $t.Count': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\tSystem.Int32\t0',
    ),
    '$t = @(1, 2) * 2; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2 1 2',
            'OUT\tSystem.Int32\t4',
        ),
    '$t = 2 * @(1, 2); Write-Output (,$t); Write-Output $t.Count': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\tSystem.Int32\t0',
    ),
    '$t = @(1, 2) -band 1; Write-Output (,$t); Write-Output $t.Count': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\tSystem.Int32\t0',
    ),
    '$t = @() + 1; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1',
            'OUT\tSystem.Int32\t1',
        ),
    '$t = @(1, 2) + $null; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2 ',
            'OUT\tSystem.Int32\t3',
        ),
    '$t = $null + @(1, 2); Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t1 2',
            'OUT\tSystem.Int32\t2',
        ),
    "$t = @(1, 2) + 'a'; Write-Output (,$t); Write-Output $t.Count":
        (
            'OUT\tSystem.Object[]\t1 2 a',
            'OUT\tSystem.Int32\t3',
        ),
    '$t = @(1, 2) - 1; Write-Output (,$t); Write-Output $t.Count': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\tSystem.Int32\t0',
    ),
    '$t = @(1, 2) * 0; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t',
            'OUT\tSystem.Int32\t0',
        ),
    "$t = $null + 'abc'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tabc',
            'OUT\tSystem.String\tabc',
        ),
    '$t = $null + [char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char\tA',
            'OUT\tSystem.Char\tA',
        ),
    '$t = $null + 1.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.5',
            'OUT\tSystem.Decimal\t1.5',
        ),
    '$t = $true -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 1 -and 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 1 -and 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 0 -or 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $true -xor $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 5 -xor 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'abc' -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '' -or $false; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = '0' -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'false' -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = ' ' -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [char]0 -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = [char]'0' -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 0.0 -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = -0.0 -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 0.0d -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [uint64]0 -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $null -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = @() -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = @(0) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = @(0, 0) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = @($false) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = @($null) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = @(@()) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = @(1, 2) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool][char]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = [bool][char]'0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool]0.0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]-0.0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]0.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool](0.0 / 0.0); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool]@(); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]@(0); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]@(0, 0); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool]@($false); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]@($null); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]@(@()); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = [bool]' '; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = [bool]'false'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = -not @(); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = -not @(0); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = -not '0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = -not [char]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = if ([char]0) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tno',
            'OUT\tSystem.String\tno',
        ),
    "$t = if ('0') { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tyes',
            'OUT\tSystem.String\tyes',
        ),
    "$t = if (@(@())) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tno',
            'OUT\tSystem.String\tno',
        ),
    '$t = (,(,0)) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = (,(,@())) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = (,[char]0) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = (,'') -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = (,' ') -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = (,0.0) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = (,0.0d) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool](,(,0)); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool](,[char]0); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = -not (,[char]0); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = if ((,[char]0)) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tyes',
            'OUT\tSystem.String\tyes',
        ),
    "$t = - '0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    "$t = - 'abc'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = - '5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t-5',
            'OUT\tSystem.Int32\t-5',
        ),
    "$t = if (- '0') { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tno',
            'OUT\tSystem.String\tno',
        ),
    '$t = (,@(1, 2)) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = (,$true) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [byte]0 -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 0L -or $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 1.5d -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $true -and [char]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = $true -and ''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $true -and @(); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [char]65 -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = @() * [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t.Count': (
        'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\tSystem.Int32\t0',
    ),
    '$t = @() * 5000; Write-Output (,$t); Write-Output $t.Count':
        (
            'OUT\tSystem.Object[]\t',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = (,@()) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = (,(,(,0))) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = (,1) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = (,'a') -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = (,[char]65) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = @(1, 2, 3) -and $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool](,@()); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool](,1); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = - 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = - 5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-5',
            'OUT\tSystem.Int32\t-5',
        ),
    '$t = - 0.0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t0',
            'OUT\tSystem.Double\t0',
        ),
    '$t = - 1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t-1.5',
            'OUT\tSystem.Double\t-1.5',
        ),
    '$t = - $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = - $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-1',
            'OUT\tSystem.Int32\t-1',
        ),
    '$t = - $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = - [char]65; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-65',
            'OUT\tSystem.Int32\t-65',
        ),
    '$t = - [char]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = - 1.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-1.5',
            'OUT\tSystem.Decimal\t-1.5',
        ),
    '$t = - [byte]5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t-5',
            'OUT\tSystem.Int32\t-5',
        ),
    '$t = - [uint32]1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t-1',
            'OUT\tSystem.Double\t-1',
        ),
    '$t = - (-2147483648); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t2147483648',
            'OUT\tSystem.Double\t2147483648',
        ),
    '$t = - 9223372036854775807L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int64\t-9223372036854775807',
            'OUT\tSystem.Int64\t-9223372036854775807',
        ),
    '$t = - [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t-1.84467440737096E+19',
            'OUT\tSystem.Double\t-1.84467440737096E+19',
        ),
    '$t = - @(); Write-Output (,$t); Write-Output $t': (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = - '1e3'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Double\t-1000',
            'OUT\tSystem.Double\t-1000',
        ),
    "$t = - ' 5 '; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t-5',
            'OUT\tSystem.Int32\t-5',
        ),
    "$t = - ''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Int32\t0',
        ),
    '$t = [bool][sbyte]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool][int16]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool][uint16]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool][uint32]0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool]1.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool](,$null); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [bool](,@(1, 2)); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [bool]@(0, 0, 0); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = -not (- '0'); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = (- '0') -and $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = if (- '5') { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tyes',
            'OUT\tSystem.String\tyes',
        ),
    '$t = $null -eq 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 0 -eq $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $null -eq $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '' -eq 0; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = '' -eq '0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = $null -eq ''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = '' -eq $null; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = '0' -eq 0; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 0 -eq '0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '1.0' -eq 1; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 1 -eq '1.0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -lt 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '10' -lt '9'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '10' -lt 9; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 10 -lt '9'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = '10' -ge 9; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 10 -ge '9'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '10' -ne 10; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 10 -ne '10'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 'B' -gt 'a'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'B' -cgt 'a'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'B' -igt 'a'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '10' -cle '9'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $true -eq 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $true -eq 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 2 -eq $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = $true -eq 'abc'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'abc' -eq $true; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = $true -eq ''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $false -eq 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $true -ne 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $true -gt $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $false -lt 5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = $true -ge 'abc'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -ne 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -ne $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = $null -lt 'abc'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -gt 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $null -ge 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $null -le 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 1 -lt $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 1 -gt $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 1 -le $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 1 -ge $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 1 -ne $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'abc' -lt $null; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $false -eq $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $null -eq $false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $true -eq $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 0 -gt $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -lt 0; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '' -gt $null; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = $null -lt ''; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $false -gt $null; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 1 -lt 'abc'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = 1 -gt 'abc'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tInvalidCastFromStringToInteger\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = 1 -eq 'abc'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = 1 -ne 'abc'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 1 -lt '5'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = 79228162514264337593543950335d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
        ),
    '$t = -79228162514264337593543950335d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-79228162514264337593543950335',
            'OUT\tSystem.Decimal\t-79228162514264337593543950335',
        ),
    '$t = - 79228162514264337593543950335d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-79228162514264337593543950335',
            'OUT\tSystem.Decimal\t-79228162514264337593543950335',
        ),
    '$t = 7922816251426433759354395033.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t7922816251426433759354395033.5',
            'OUT\tSystem.Decimal\t7922816251426433759354395033.5',
        ),
    '$t = 1.2345678901234567890123456789d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.2345678901234567890123456789',
            'OUT\tSystem.Decimal\t1.2345678901234567890123456789',
        ),
    '$t = 79228162514264337593543950335d - 1d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t79228162514264337593543950334',
            'OUT\tSystem.Decimal\t79228162514264337593543950334',
        ),
    '$t = 79228162514264337593543950334d + 1d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
        ),
    '$t = 79228162514264337593543950335d + 1d; Write-Output (,$t); Write-Output $t': (
        'ERROR\tRuntimeException\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = 79228162514264337593543950335d * 1d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
        ),
    '$t = 79228162514264337593543950335d / 1d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
        ),
    '$t = 79228162514264337593543950335d - -1d; Write-Output (,$t); Write-Output $t': (
        'ERROR\tRuntimeException\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = 1.2345678901234567890123456789d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.2345678901234567890123456789',
            'OUT\tSystem.Decimal\t1.2345678901234567890123456789',
        ),
    '$t = 1.50d + 1.50d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t3.00',
            'OUT\tSystem.Decimal\t3.00',
        ),
    '$t = 1d / 3d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0.3333333333333333333333333333',
            'OUT\tSystem.Decimal\t0.3333333333333333333333333333',
        ),
    '$t = 1d / 0d; Write-Output (,$t); Write-Output $t': (
        'ERROR\tRuntimeException\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [string]1.50d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.50',
            'OUT\tSystem.String\t1.50',
        ),
    '$t = [string]0.5d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t0.5',
            'OUT\tSystem.String\t0.5',
        ),
    "$t = 'a' + 0.5d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta0.5',
            'OUT\tSystem.String\ta0.5',
        ),
    "$t = 'a' + $false; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\taFalse',
            'OUT\tSystem.String\taFalse',
        ),
    '$t = [string]$false; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\tFalse',
            'OUT\tSystem.String\tFalse',
        ),
    "$t = 'a' + 1L; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta1',
            'OUT\tSystem.String\ta1',
        ),
    '$t = [string]1L; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1',
            'OUT\tSystem.String\t1',
        ),
    "$t = 'a' + 79228162514264337593543950335d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta79228162514264337593543950335',
            'OUT\tSystem.String\ta79228162514264337593543950335',
        ),
    '$t = [string]79228162514264337593543950335d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t79228162514264337593543950335',
            'OUT\tSystem.String\t79228162514264337593543950335',
        ),
    "$t = 'a' + [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta18446744073709551615',
            'OUT\tSystem.String\ta18446744073709551615',
        ),
    '$t = [string][uint64]18446744073709551615; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t18446744073709551615',
            'OUT\tSystem.String\t18446744073709551615',
        ),
    "$t = 'a' + -1.50d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta-1.50',
            'OUT\tSystem.String\ta-1.50',
        ),
    '$t = [string]-1.50d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t-1.50',
            'OUT\tSystem.String\t-1.50',
        ),
    "$t = 'a' + [char]65; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\taA',
            'OUT\tSystem.String\taA',
        ),
    '$t = - 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0',
            'OUT\tSystem.Decimal\t0',
        ),
    '$t = - 0.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0',
            'OUT\tSystem.Decimal\t0',
        ),
    '$t = 79228162514264337593543950335d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
            'OUT\tSystem.Decimal\t79228162514264337593543950335',
        ),
    "$t = '1000' -eq 1e3d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'a' + 1e3d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\ta1000',
            'OUT\tSystem.String\ta1000',
        ),
    "$t = 'x' + 1.0d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1',
            'OUT\tSystem.String\tx1',
        ),
    "$t = [char]48 * '1'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = $true * '1'; Write-Output (,$t); Write-Output $t": (
        'ERROR\tMethodNotFound\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = [char]48 * 2; Write-Output (,$t); Write-Output $t': (
        'ERROR\tNotADefinedOperationForType\tSystem.Management.Automation.RuntimeException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = 2 * [char]48; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t96',
            'OUT\tSystem.Int32\t96',
        ),
    '$t = $true - 1.0d; Write-Output (,$t); Write-Output $t': (
        'ERROR\tSystem.InvalidOperationException\tSystem.InvalidOperationException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = $true + 1.0d; Write-Output (,$t); Write-Output $t': (
        'ERROR\tSystem.InvalidOperationException\tSystem.InvalidOperationException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    '$t = 1.0d - $true; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t0',
            'OUT\tSystem.Decimal\t0',
        ),
    "$t = [char]48 - '1'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Int32\t47',
            'OUT\tSystem.Int32\t47',
        ),
    '$t = $true - 1.5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t-0.5',
            'OUT\tSystem.Double\t-0.5',
        ),
    '$t = $true / 1.0d; Write-Output (,$t); Write-Output $t': (
        'ERROR\tSystem.InvalidOperationException\tSystem.InvalidOperationException',
        'OUT\t\t<null>',
        'OUT\t\t<null>',
    ),
    "$t = [char]48 -eq '0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [char]48 -eq 48; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [char]65 -eq [char]97; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = [char]65 -ceq [char]97; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [char]97 -lt [char]66; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = [char]65 -lt [char]97; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = 'ss' -eq [char]0x00DF; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = [char]0x00DF -eq 'ss'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $true -lt 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $true -gt 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = $true -eq '0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -lt -5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = $null -gt -5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$t = $null -le -5; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = @(1, 2) -eq $null; Write-Output (,$t); Write-Output $t':
        ('OUT\tSystem.Object[]\t',),
    "$t = '2' -lt '10'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$t = '10' -le '9'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "$t = '10' -gt 9; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
        ),
    '$t = 9.9999999999999999999999999999d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t10',
            'OUT\tSystem.Decimal\t10',
        ),
    '$t = 1.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.0',
            'OUT\tSystem.Decimal\t1.0',
        ),
    '$t = [string]1.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.0',
            'OUT\tSystem.String\t1.0',
        ),
    '$t = 1.0d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1',
            'OUT\tSystem.Decimal\t1',
        ),
    "$t = 'x' + 1.10d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.10',
            'OUT\tSystem.String\tx1.10',
        ),
    '$t = [string]1.10d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.10',
            'OUT\tSystem.String\t1.10',
        ),
    '$t = 1.10d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.10',
            'OUT\tSystem.Decimal\t1.10',
        ),
    '$t = [string]1.000d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.000',
            'OUT\tSystem.String\t1.000',
        ),
    "$t = 'x' + 2.0d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx2',
            'OUT\tSystem.String\tx2',
        ),
    '$t = [string]2.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t2.0',
            'OUT\tSystem.String\t2.0',
        ),
    '$t = [string]0.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t0.0',
            'OUT\tSystem.String\t0.0',
        ),
    "$z = 1.0d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.0',
            'OUT\tSystem.String\tx1.0',
        ),
    "$z = 1.10d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.10',
            'OUT\tSystem.String\tx1.10',
        ),
    '$z = 1.0d; $t = $z + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.0',
            'OUT\tSystem.Decimal\t1.0',
        ),
    "$t = 'x' + 1.00d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1',
            'OUT\tSystem.String\tx1',
        ),
    "$t = 'x' + 1.000d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1',
            'OUT\tSystem.String\tx1',
        ),
    "$t = 'x' + 1.100d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.100',
            'OUT\tSystem.String\tx1.100',
        ),
    "$t = 'x' + 10.0d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx10',
            'OUT\tSystem.String\tx10',
        ),
    "$t = 'x' + 0.0d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx0',
            'OUT\tSystem.String\tx0',
        ),
    "$t = 'x' + 1.2300d; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.2300',
            'OUT\tSystem.String\tx1.2300',
        ),
    "$z = 1.00d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.00',
            'OUT\tSystem.String\tx1.00',
        ),
    "$z = 1.000d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.000',
            'OUT\tSystem.String\tx1.000',
        ),
    "$z = 1.100d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.100',
            'OUT\tSystem.String\tx1.100',
        ),
    '$t = 1.00d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1',
            'OUT\tSystem.Decimal\t1',
        ),
    '$t = 1.000d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1',
            'OUT\tSystem.Decimal\t1',
        ),
    '$t = 1.10d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.10',
            'OUT\tSystem.Decimal\t1.10',
        ),
    '$t = 1.100d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.100',
            'OUT\tSystem.Decimal\t1.100',
        ),
    '$t = 1.0d - 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1',
            'OUT\tSystem.Decimal\t1',
        ),
    '$t = 1.0d * 1d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1',
            'OUT\tSystem.Decimal\t1',
        ),
    '$t = 1.0d / 1d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1',
            'OUT\tSystem.Decimal\t1',
        ),
    '$t = 2.50d + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t2.50',
            'OUT\tSystem.Decimal\t2.50',
        ),
    '$t = 1.500d + 1.500d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t3.000',
            'OUT\tSystem.Decimal\t3.000',
        ),
    '$t = 1.0d + 2.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t3',
            'OUT\tSystem.Decimal\t3',
        ),
    '$z = 1.00d; $t = $z + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.00',
            'OUT\tSystem.Decimal\t1.00',
        ),
    '$z = 1.100d; $t = $z + 0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t1.100',
            'OUT\tSystem.Decimal\t1.100',
        ),
    '$z = 1.50d; $t = $z + 1.50d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t3.00',
            'OUT\tSystem.Decimal\t3.00',
        ),
    '$t = - 1.0d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-1',
            'OUT\tSystem.Decimal\t-1',
        ),
    '$t = - 1.00d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-1',
            'OUT\tSystem.Decimal\t-1',
        ),
    '$t = - 1.10d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-1.10',
            'OUT\tSystem.Decimal\t-1.10',
        ),
    '$z = 1.0d; $t = - $z; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Decimal\t-1.0',
            'OUT\tSystem.Decimal\t-1.0',
        ),
    '$t = [string]1.00d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.00',
            'OUT\tSystem.String\t1.00',
        ),
    '$t = [string]1.100d; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.String\t1.100',
            'OUT\tSystem.String\t1.100',
        ),
    "$t = 'x' + (1.0d); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1',
            'OUT\tSystem.String\tx1',
        ),
    "$t = 'x' + [decimal]'1.0'; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tx1.0',
            'OUT\tSystem.String\tx1.0',
        ),
    "Write-Output ([Text.Encoding].GetProperty('UTF8').GetValue($Null))":
        ('OUT\tSystem.Text.UTF8Encoding\tSystem.Text.UTF8Encoding',),
    "Write-Output ([Text.Encoding].GetProperty('UTF8').GetValue($Null, $Null))":
        ('OUT\tSystem.Text.UTF8Encoding\tSystem.Text.UTF8Encoding',),
    "Write-Output ([object]::ReferenceEquals("
    "[Text.Encoding].GetProperty('UTF8').GetValue($Null), [Text.Encoding]::UTF8))":
        ('OUT\tSystem.Boolean\tTrue',),
    "$t = [Convert].GetMethod('FromBase64String', [type[]]@([string]))"
    ".Invoke($Null, @('aGk=')); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte[]\t104 105',
            'OUT\tSystem.Byte\t104',
            'OUT\tSystem.Byte\t105',
        ),
    "$sb = New-Object Text.StringBuilder -ArgumentList 'aGk='; $x = $sb.ToString(); "
    "$t = [Convert].GetMethod('FromBase64String', [type[]]@([string]))"
    ".Invoke($Null, @($x)); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte[]\t104 105',
            'OUT\tSystem.Byte\t104',
            'OUT\tSystem.Byte\t105',
        ),
    "$t = [Text.StringBuilder]::new('ab').ToString(); Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.String\tab',
            'OUT\tSystem.String\tab',
        ),
    "$a = [int[]](1, 2); $a[0] = '5'; $t = $a[0]; Write-Output (,$t); Write-Output ($t + 1)":
        (
            'OUT\tSystem.Int32\t5',
            'OUT\tSystem.Int32\t6',
        ),
    '$a = [int[]](1, 2); $a[0] = 2.5; $t = $a[0]; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int32\t2',
            'OUT\tSystem.Int32\t2',
        ),
    '$a = [byte[]](1, 2); $a[0] = 300; $t = $a[0]; Write-Output (,$t); Write-Output $t':
        (
            'ERROR\tInvalidCastIConvertible\tSystem.Management.Automation.RuntimeException',
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t1',
        ),
    "$a = New-Object byte[] 1; $a[0] = '7'; $t = $a[0]; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte\t7',
            'OUT\tSystem.Byte\t7',
        ),
    '$a = New-Object char[] 1; $a[0] = 72; $t = $a[0]; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Char\tH',
            'OUT\tSystem.Char\tH',
        ),
    "$a = @(1, 2); $a[0] = '5'; $t = $a[0]; Write-Output (,$t); Write-Output ($t + 1)":
        (
            'OUT\tSystem.String\t5',
            'OUT\tSystem.String\t51',
        ),
    "$a = 'a,b' -split ','; $a[0] = 5; $t = $a[0]; Write-Output (,$t); Write-Output ($t + 1)":
        (
            'OUT\tSystem.String\t5',
            'OUT\tSystem.String\t51',
        ),
    "$a = 'a,b' -split ','; $a[0] = $null; $t = $a[0]; Write-Output (,$t); Write-Output ($null -eq $t)":
        (
            'OUT\tSystem.String\t',
            'OUT\tSystem.Boolean\tFalse',
        ),
    "$a = 'a,b' -split ','; Write-Output (,$a)":
        ('OUT\tSystem.String[]\ta b',),
    "$a = 'a,b'.Split(','); Write-Output (,$a)":
        ('OUT\tSystem.String[]\ta b',),
    "$a = [Text.Encoding]::ASCII.GetBytes('ab'); Write-Output (,$a)":
        ('OUT\tSystem.Byte[]\t97 98',),
    "$a = [Convert]::FromBase64String('aGk='); Write-Output (,$a)":
        ('OUT\tSystem.Byte[]\t104 105',),
    '$a = New-Object byte[] 2; Write-Output (,$a)':
        ('OUT\tSystem.Byte[]\t0 0',),
    '$a = [int[]](1, 2); Write-Output (,$a)':
        ('OUT\tSystem.Int32[]\t1 2',),
    "foreach ($b in ([byte[]]@()), ([byte[]](0)), ([byte[]](1, 2)), ([char[]]''), ([char[]]'a'), ([char[]][char]0)) "
    '{ Write-Output ([bool]$b) }':
        (
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tFalse',
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$b = [byte[]](1, 2); $t = $b + 3; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Object[]\t1 2 3',
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t2',
            'OUT\tSystem.Int32\t3',
        ),
    '$t = [byte[]](1, 2) + 3; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Object[]\t1 2 3',
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t2',
            'OUT\tSystem.Int32\t3',
        ),
    '$b = [byte[]](1, 2); $t = $b * 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Byte[]\t1 2 1 2',
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t2',
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t2',
        ),
    '$t = [byte[]](1, 2) * 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Byte[]\t1 2 1 2',
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t2',
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t2',
        ),
    '$b = [byte[]](1, 2); $t = $b -eq 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Object[]\t2',
            'OUT\tSystem.Byte\t2',
        ),
    '$t = [byte[]](1, 2) -eq 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }':
        (
            'OUT\tSystem.Object[]\t2',
            'OUT\tSystem.Byte\t2',
        ),
    "$c = [char[]]'ab'; $t = $c -eq 'a'; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }":
        (
            'OUT\tSystem.Object[]\ta',
            'OUT\tSystem.Char\ta',
        ),
    '$s = [string[]]@(); $t = $s -and $true; Write-Output (,$t)':
        ('OUT\tSystem.Boolean\tFalse',),
    "$c = [char[]]'ab'; $t = @(0) + $c; Write-Output (,$t); Write-Output $t.Count; foreach ($e in $t) { Write-Output $e }":
        (
            'OUT\tSystem.Object[]\t0 a b',
            'OUT\tSystem.Int32\t3',
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Char\ta',
            'OUT\tSystem.Char\tb',
        ),
    '$a = [byte[]](1, 2); $b = [byte[]]$a; $b[0] = 9; Write-Output $a[0]; Write-Output ([object]::ReferenceEquals($a, $b))':
        (
            'OUT\tSystem.Byte\t9',
            'OUT\tSystem.Boolean\tTrue',
        ),
    '$k = 1, 2; $b = $null; $b += $k; $b[0] = 9; Write-Output $k[0]':
        ('OUT\tSystem.Int32\t9',),
    '$i = 1, 2; $o = @(0) + (,$i); $o[1][0] = 9; Write-Output $i[0]':
        ('OUT\tSystem.Int32\t9',),
    "function g { }; $x = g; $x; Write-Output 'a'; Write-Output $x; Write-Output 'b'; "
    'Write-Output @($x).Count; Write-Output ($null -eq $x); Write-Output ($x + 1)':
        (
            'OUT\tSystem.String\ta',
            'OUT\t\t<null>',
            'OUT\tSystem.String\tb',
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Int32\t1',
        ),
    "function g { }; $x = g; $x | ForEach-Object { 'ran' }; Write-Output 'end'":
        ('OUT\tSystem.String\tend',),
    "function g { }; $x = g; foreach ($i in $x) { 'loop' }; Write-Output 'end'":
        ('OUT\tSystem.String\tend',),
    'function g { }; $x = g; function zqh($p) { Write-Output ($null -eq $p); Write-Output @($p).Count }; zqh $x':
        (
            'OUT\tSystem.Boolean\tTrue',
            'OUT\tSystem.Int32\t1',
        ),
    'function g { }; $x = g; $y = $x; Write-Output @($y).Count':
        ('OUT\tSystem.Int32\t0',),
    'function g { }; $x = g; $y = @($x, 1); Write-Output $y.Count':
        ('OUT\tSystem.Int32\t2',),
    '$x = Write-Output 1 > $null; Write-Output @($x).Count':
        ('OUT\tSystem.Int32\t0',),
    '$t = [byte]255 -shl 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t254',
            'OUT\tSystem.Byte\t254',
        ),
    '$t = [byte]65 -shl 7; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t128',
            'OUT\tSystem.Byte\t128',
        ),
    '$t = [byte]1 -shl 32; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t1',
        ),
    '$t = [byte]255 -shr 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t127',
            'OUT\tSystem.Byte\t127',
        ),
    '$t = [sbyte]64 -shl 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.SByte\t-128',
            'OUT\tSystem.SByte\t-128',
        ),
    '$t = [int16]16384 -shl 2; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Int16\t0',
            'OUT\tSystem.Int16\t0',
        ),
    '$t = [uint32]4294967295 -shl 1; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.UInt32\t4294967294',
            'OUT\tSystem.UInt32\t4294967294',
        ),
    '$l = [byte]255; $r = 1; $t = $l -shl $r; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t254',
            'OUT\tSystem.Byte\t254',
        ),
    '$l = [byte]65; $r = 7; $t = $l -shl $r; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t128',
            'OUT\tSystem.Byte\t128',
        ),
    '$l = [byte]1; $r = -1; $t = $l -shl $r; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t0',
            'OUT\tSystem.Byte\t0',
        ),
    '$l = [byte]1; $r = 32; $t = $l -shl $r; Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Byte\t1',
            'OUT\tSystem.Byte\t1',
        ),
    "$b = [Convert]::FromBase64String('QQ=='); $t = $b[0] -shl 7; Write-Output (,$t); Write-Output $t":
        (
            'OUT\tSystem.Byte\t128',
            'OUT\tSystem.Byte\t128',
        ),
}


#: What 5.1 wrote for each row of `corpus.CALLS`.
CALL_TRANSCRIPTS: dict[str, tuple[str, ...]] = {
    '$t = [Math]::Sqrt(36); Write-Output (,$t); Write-Output $t':
        (
            'OUT\tSystem.Double\t6',
            'OUT\tSystem.Double\t6',
        ),
    'foreach ($a in 0, 1, -1, 2147483647, -2147483648, 9223372036854775807, -9223372036854775808, 0.25, -0.25, 1e308, -1e308, 4.9e-324, 79228162514264337593543950335d, -79228162514264337593543950335d, 0.0000000000000000000000000001d, [double]::NaN, [double]::PositiveInfinity, [double]::NegativeInfinity, [byte]255, [sbyte]-128, [int16]-32768, [uint16]65535, [uint32]4294967295, [uint64]18446744073709551615, [single]3.4e38, [single]-1) { Write-Output $a.GetType().FullName; Write-Output (,[Math]::Sqrt($a)) }':
        (
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Double\t0',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Double\t1',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Double\t46340.950001052',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Int64',
            'OUT\tSystem.Double\t3037000499.97605',
            'OUT\tSystem.String\tSystem.Int64',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\t0.5',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\t1E+154',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\t2.22275874948508E-162',
            'OUT\tSystem.String\tSystem.Decimal',
            'OUT\tSystem.Double\t281474976710656',
            'OUT\tSystem.String\tSystem.Decimal',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Decimal',
            'OUT\tSystem.Double\t1E-14',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\tInfinity',
            'OUT\tSystem.String\tSystem.Double',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Byte',
            'OUT\tSystem.Double\t15.9687194226713',
            'OUT\tSystem.String\tSystem.SByte',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.Int16',
            'OUT\tSystem.Double\tNaN',
            'OUT\tSystem.String\tSystem.UInt16',
            'OUT\tSystem.Double\t255.998046867549',
            'OUT\tSystem.String\tSystem.UInt32',
            'OUT\tSystem.Double\t65535.9999923706',
            'OUT\tSystem.String\tSystem.UInt64',
            'OUT\tSystem.Double\t4294967296',
            'OUT\tSystem.String\tSystem.Single',
            'OUT\tSystem.Double\t1.8439088784819E+19',
            'OUT\tSystem.String\tSystem.Single',
            'OUT\tSystem.Double\tNaN',
        ),
    '$t = [array]::Reverse((1, 2, 3, 4)); Write-Output ($null -eq $t)':
        (
            'OUT\tSystem.Boolean\tTrue',
        ),
    "foreach ($l in @(@(), @(1), @($null), (,1), (1, 'a', $null, @(2, 3)))) { Write-Output $l.GetType().FullName; [array]::Reverse($l) }; Write-Output 'after'":
        (
            'OUT\tSystem.String\tSystem.Object[]',
            'OUT\tSystem.String\tSystem.Object[]',
            'OUT\tSystem.String\tSystem.Object[]',
            'OUT\tSystem.String\tSystem.Object[]',
            'OUT\tSystem.String\tSystem.Object[]',
            'OUT\tSystem.String\tafter',
        ),
    'foreach ($a in 0, -1, 2147483647, -2147483648) { Write-Output $a.GetType().FullName; Write-Output (,$a.GetHashCode()) }':
        (
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Int32\t0',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Int32\t-1',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Int32\t2147483647',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Int32\t-2147483648',
        ),
    '$types = foreach ($i in 1..2000) { (Get-Random).GetType().FullName }; Write-Output ($types | Sort-Object -Unique)':
        (
            'OUT\tSystem.String\tSystem.Int32',
        ),
    '$t = (Get-Random).GetHashCode(); Write-Output $t.GetType().FullName':
        (
            'OUT\tSystem.String\tSystem.Int32',
        ),
    "$PSDefaultParameterValues = @{ 'Get-Random:Maximum' = 0 }; $t = Get-Random; Write-Output ($null -eq $t)":
        (
            'ERROR\tMinGreaterThanOrEqualMax,Microsoft.PowerShell.Commands.GetRandomCommand\tSystem.ArgumentException',
            'OUT\tSystem.Boolean\tTrue',
        ),
    "'a', 1, $null, @(1, 2), (New-Object Object) | Out-Null; Write-Output 'after'":
        (
            'OUT\tSystem.String\tafter',
        ),
    "try { $null = Get-Process; Write-Output 'ok' } catch { Write-Output 'caught' }":
        (
            'OUT\tSystem.String\tok',
        ),
    'foreach ($n in 0, 1, 2147483647) { Write-Output $n.GetType().FullName; $t = 1, 2, 3 | Select-Object -First $n; Write-Output (,$t) }':
        (
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\t\t<null>',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Int32\t1',
            'OUT\tSystem.String\tSystem.Int32',
            'OUT\tSystem.Object[]\t1 2 3',
        ),
    "foreach ($a in 'a', 1) { Write-Output $a.GetType().FullName; Write-Host $a }; Write-Host; Write-Output 'after'":
        (
            'OUT\tSystem.String\tSystem.String',
            'INFO\ta',
            'OUT\tSystem.String\tSystem.Int32',
            'INFO\t1',
            'INFO\t',
            'OUT\tSystem.String\tafter',
        ),
}

#: The rows of `corpus.CALLS` and `corpus.TYPES` each fact of
#: `refinery.lib.scripts.ps1.data.CALL_FACTS` was measured on, keyed by the type that owns the
#: call, empty for a command, and the call's lowercased name.
CALL_FACT_WITNESSES: dict[tuple[str, str], tuple[str, ...]] = {
    ('System.Math', 'sqrt'): (
        '$t = [Math]::Sqrt(36); Write-Output (,$t); Write-Output $t',
        'foreach ($a in 0, 1, -1, 2147483647, -2147483648, 9223372036854775807, -9223372036854775808, 0.25, -0.25, 1e308, -1e308, 4.9e-324, 79228162514264337593543950335d, -79228162514264337593543950335d, 0.0000000000000000000000000001d, [double]::NaN, [double]::PositiveInfinity, [double]::NegativeInfinity, [byte]255, [sbyte]-128, [int16]-32768, [uint16]65535, [uint32]4294967295, [uint64]18446744073709551615, [single]3.4e38, [single]-1) { Write-Output $a.GetType().FullName; Write-Output (,[Math]::Sqrt($a)) }',
    ),
    ('System.Array', 'reverse'): (
        '$t = [array]::Reverse((1, 2, 3, 4)); Write-Output ($null -eq $t)',
        "foreach ($l in @(@(), @(1), @($null), (,1), (1, 'a', $null, @(2, 3)))) { Write-Output $l.GetType().FullName; [array]::Reverse($l) }; Write-Output 'after'",
    ),
    ('System.Int32', 'gethashcode'): (
        'foreach ($a in 0, -1, 2147483647, -2147483648) { Write-Output $a.GetType().FullName; Write-Output (,$a.GetHashCode()) }',
        '$t = (Get-Random).GetHashCode(); Write-Output $t.GetType().FullName',
    ),
    ('System.Text.StringBuilder', 'tostring'): (
        "$t = [Text.StringBuilder]::new('ab').ToString(); Write-Output (,$t); Write-Output $t",
    ),
    ('', 'get-random'): (
        '$types = foreach ($i in 1..2000) { (Get-Random).GetType().FullName }; Write-Output ($types | Sort-Object -Unique)',
        '$t = (Get-Random).GetHashCode(); Write-Output $t.GetType().FullName',
    ),
    ('', 'out-null'): (
        "'a', 1, $null, @(1, 2), (New-Object Object) | Out-Null; Write-Output 'after'",
    ),
    ('', 'get-process'): (
        "try { $null = Get-Process; Write-Output 'ok' } catch { Write-Output 'caught' }",
    ),
    ('', 'select-object'): (
        'foreach ($n in 0, 1, 2147483647) { Write-Output $n.GetType().FullName; $t = 1, 2, 3 | Select-Object -First $n; Write-Output (,$t) }',
    ),
    ('', 'write-host'): (
        "foreach ($a in 'a', 1) { Write-Output $a.GetType().FullName; Write-Host $a }; Write-Host; Write-Output 'after'",
    ),
}


#: Rows of `corpus.TYPES` whose deobfuscation does not behave like the row. Held apart from
#: `BEHAVIOUR_DEFECTS` rather than merged into it, because that table carries one entry per defect
#: with a host-free twin for each, and these share a handful of root causes: the cast whose target
#: the fold drops.
#:
#: The Char erasure is gone from this table: the interpreter carries a Char now, so a `[char]` cast
#: inside a body it folds leaves as the Char it produced rather than the one-character String it
#: spells, and the row that carried it behaves like its snippet.
TYPE_DEFECTS: dict[str, str] = {
    "$t = [Convert].GetMethod('FromBase64String', [type[]]@([string]))"
    ".Invoke($Null, @('aGk=')); Write-Output (,$t); Write-Output $t":
        'The method answers a Byte[], and the constant the fold writes for it spells its elements '
        'as the Int32 literals a numeral is, so the values and everything they print agree and the '
        'recorded type of each item does not. The same spelling the fold produces is what the '
        'direct call folds to, so the divergence is the renderer\'s and not the fold\'s.',
    "$a = New-Object byte[] '0b10'; $t = $a.Count; Write-Output (,$t); Write-Output $t":
        'The constructor rejects the numeral a based literal is on 5.1 and writes the error the '
        'transcript starts with, and the value the row measures after it is the zero of an empty '
        'array. The interpreter reads the numeral the base its spelling states, so the fold answers '
        'the two elements it counts and the error record alone is the difference.',
    "$a = New-Object byte[] '0o10'; $t = $a.Count; Write-Output (,$t); Write-Output $t":
        'The constructor rejects the numeral a based literal is on 5.1 and writes the error the '
        'transcript starts with, and the value the row measures after it is the zero of an empty '
        'array. The interpreter reads the numeral the base its spelling states, so the fold answers '
        'the eight elements it counts and the error record alone is the difference.',
    "$a = 'a,b' -split ','; $a[0] = 5; $t = $a[0]; Write-Output (,$t); Write-Output ($t + 1)":
        '`-split` hands out a `String[]`, so the store converts 5 to the String `5` and the '
        'addition concatenates to `51`. The interpreter keeps the Int32, and the fold writes 5 '
        'and 6.',
    "$a = 'a,b' -split ','; $a[0] = $null; $t = $a[0]; Write-Output (,$t); Write-Output ($null -eq $t)":
        'The store into the `String[]` converts `$null` to the empty String, which is not `$null`. '
        'The interpreter stores `$null`, and the fold writes `$Null` and `$True`.',
    "$a = 'a,b' -split ','; Write-Output (,$a)":
        'The fold spells the `String[]` the operator hands out as an array literal, which is an '
        '`Object[]`: the values agree and the recorded type of the array does not.',
    "$a = 'a,b'.Split(','); Write-Output (,$a)":
        'The same spelling, of the `String[]` the method hands out.',
    "$a = [Convert]::FromBase64String('aGk='); Write-Output (,$a)":
        'The same spelling, of the `Byte[]` the method hands out: its elements are written as '
        'Int32 numerals and the array as an `Object[]`.',
    "$b = [Convert]::FromBase64String('QQ=='); $t = $b[0] -shl 7; Write-Output (,$t); Write-Output $t":
        'The element is a Byte, and a shift of a Byte computes in the Byte, so 65 shifted by 7 is '
        '128. The fold spells the elements of the array as Int32 numerals, so the shift is one of '
        'an Int32 and the output writes 8320.',
}

#: Which words 5.1 read as a command name, for each script whose corruption entry turns on where a
#: command name ends. A name runs to whitespace: that is one claim, and every entry is a case of it.
COMMAND_NAMES: dict[str, tuple[str, ...]] = {
    R'.\a.ps1': (R'.\a.ps1',),
    R'. .\a.ps1': (R'.\a.ps1',),
    'Copy-Item . dest': ('Copy-Item',),
    'Test-Path .': ('Test-Path',),
    'Get-ChildItem . -Recurse': ('Get-ChildItem',),
    'Copy-Item .. dest': ('Copy-Item',),
    R'C:\x\y.exe': (R'C:\x\y.exe',),
    'Exit-PSSession': ('Exit-PSSession',),
    'Break-Glass': ('Break-Glass',),
    'Return-Value': ('Return-Value',),
    'exit 1': (),
    'openssl enc -d -a -in x': ('openssl',),
    'foo.exe -noprofile -file x': ('foo.exe',),
    'try{foo}catch[System.Exception]{bar}': ('foo', 'catch[System.Exception]', 'bar'),
    'try{foo}catch [System.Exception]{bar}': ('foo', 'bar'),
    'try{foo}catch{bar}': ('foo', 'bar'),
    'Get-Content < in.txt > out.txt': ('Get-Content',),
    'Get-Content < in.txt': ('Get-Content',),
    '% { Write-Host 1 }': ('%', 'Write-Host'),
    'ForEach-Object { Write-Host 1 }': ('ForEach-Object', 'Write-Host'),
}


def rewritten_by(unit, snippets: Sequence[str]) -> Callable[[str], str]:
    """
    What `unit` makes of each of `snippets`, computed before any host starts and handed back as a
    lookup. `behaviours` runs its hosts on a thread pool and calls the rewrite from each of them,
    and a unit is a generator rather than a function: entered from two threads at once it raises
    `ValueError: generator already executing`, which reads as a broken host rather than as what it
    is. Rewriting up front is also the more honest boundary, because what the hosts are asked to
    run is then settled before any measurement begins.
    """
    emitted = {snippet: bytes(snippet.encode('utf8') | unit).decode('utf8') for snippet in snippets}
    return emitted.__getitem__


@functools.cache
def what_each_snippet_writes() -> dict[str, tuple[str, ...]]:
    """
    What each snippet of the reviewed corpus writes, measured once and handed to every question
    that asks: the two differentials below put the same snippets to the same host, and a second
    measurement of the same run would only set a flaky host apart from a defect by answering the
    two questions differently. Each differential still measures its own *output*, which is what
    its model can change.
    """
    snippets = (*corpus.BEHAVIOURS, *corpus.CLAIMS)
    return dict(zip(snippets, behaviours(snippets)))


def has_parse_error(source: str) -> bool:
    """
    Whether our parser reported a problem with `source`. This is not `is_well_formed`, which also
    asks whether every node can be printed — a different question, defined for the fidelity law.
    """
    return any(isinstance(node, Ps1ErrorNode) for node in Ps1Parser(source).parse().walk())


@functools.cache
def asked_of_the_host() -> tuple[str, ...]:
    """
    Every source 5.1 is asked to parse, deduplicated and in a stable order: the reviewed corpus, and
    the fragments of `test_parser_shape.py`, whose expected tree was transcribed by hand from a 5.1
    session. Those fragments stay where they are rather than moving here, because a source is only
    worth reading beside the tree it is paired with; what they add is the other two questions a host
    can answer about them, which is whether 5.1 accepts them and whether it accepts what we print.

    Their trees are deliberately not re-derived. 5.1 wraps most nodes in a `NamedBlockAst`,
    `StatementBlockAst` or `CommandExpressionAst` we have no counterpart for, and names its classes
    where we name our fields, so a comparison would run through a normalizer of ours — and a
    hand-transcribed witness is worth more than a re-derivation through our own assumptions.

    Nothing here is executed. `corpus.executable()` remains exactly the text that may be run, which
    is where the judgement that a script is synthetic, small and safe is recorded.
    """
    seen: dict[str, None] = {}
    for source in corpus.oracle_corpus():
        seen.setdefault(source, None)
    for shape in SHAPES:
        seen.setdefault(inspect.cleandoc(shape.source), None)
    return tuple(seen)


class Ps1OracleTest(TestBase):
    """
    A test that may reach a PowerShell host. The sample store is taken away rather than merely
    left unused: `download_sample` is inherited from `TestBase` by every test in the suite, so a
    check that this module imports nothing from `samples` would guard the wrong boundary.
    """

    def download_sample(self, *args, **kwargs):
        raise AssertionError('a test that can reach a PowerShell host may not load a sample')


class TestPs1OracleIsAvailableOnWindows(TestBase):

    @unittest.skipUnless(sys.platform == 'win32', 'not a Windows host')
    def test_windows_powershell_is_present_on_a_windows_host(self):
        self.assertIsNotNone(windows_powershell())


#: What a payload holds beyond the sources the budget is charged for: the brackets around them.
_PAYLOAD_WRAPPER = len('[]')


class _RecordingEchoHost:
    """
    What the echo script does to a payload, in process, and a record of every payload it was asked
    about. The JSON is read back out of the script the host was handed rather than serialised again
    here: what a batch costs is a question about the module's own two halves, and a stand-in that
    spelled the payload itself would answer it with what the test believes instead.
    """

    def __init__(self):
        self.batches: list[str] = []

    def __call__(self, script: str, timeout: float = 120.0) -> Behaviour:
        head, tail = oracle._ECHO_SCRIPT.split('@PAYLOAD@')
        batch = base64.b64decode(script[len(head):len(script) - len(tail)]).decode('utf-8')
        self.batches.append(batch)
        echoed = [
            base64.b64encode(source.encode('utf-8')).decode('ascii')
            for source in json.loads(batch)
        ]
        return Behaviour(json.dumps({'echoed': echoed}), '', 0)


class TestPs1OracleBatchesFitTheBudget(Ps1OracleTest):
    """
    `_BATCH_BUDGET` is a bound on the JSON one batch of sources comes to rather than an estimate of
    it, so what `_batches` charges for a source has to be what `_ask` then serialises for it. A
    discrepancy between the two is paid once for every source in a batch, which is why many short
    sources is the case that tells a bound from an estimate. No host is started, so this measures
    the same thing wherever the tests run.
    """

    def _batches_sent(self, sources: Sequence[str]) -> list[str]:
        host = _RecordingEchoHost()
        with patch.object(oracle, 'run', host):
            echo(sources)
        return host.batches

    def _beyond_the_budget(self, sources: Sequence[str]) -> list[int]:
        return [
            len(batch) for batch in self._batches_sent(sources)
            if len(batch) > oracle._BATCH_BUDGET + _PAYLOAD_WRAPPER
        ]

    def test_no_batch_of_the_corpus_carries_more_json_than_the_budget(self):
        self.assertEqual(self._beyond_the_budget(asked_of_the_host()), [])

    def test_no_batch_of_many_short_sources_carries_more_json_than_the_budget(self):
        self.assertEqual(self._beyond_the_budget(['$x'] * 4000), [])

    def test_every_source_travels_to_a_host_exactly_once_and_in_order(self):
        sources = list(asked_of_the_host())
        host = _RecordingEchoHost()
        with patch.object(oracle, 'run', host):
            self.assertEqual(echo(sources), sources)


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1OracleMeasuresWhatItClaims(Ps1OracleTest):
    """
    A harness that answered "no errors, no tokens" for everything would make every comparison in
    this file pass at once, so it is asked questions whose answers are known.
    """

    def test_the_host_is_windows_powershell_five_one(self):
        host = host_info()
        self.assertEqual(
            (host.edition, host.major >= 5, host.language),
            ('Desktop', True, 'FullLanguage'),
            F'the host on PATH is {host}',
        )

    def test_a_construct_powershell_cannot_parse_is_reported_as_an_error(self):
        report, = parse_reports(['if ('])
        self.assertEqual(report.errors, ('IfStatementMissingCondition',))

    def test_a_construct_powershell_accepts_is_reported_without_error(self):
        report, = parse_reports(['Write-Output 1'])
        self.assertEqual((report.errors, report.failed), ((), ''))

    def test_every_source_in_a_batch_gets_its_own_report(self):
        sources = ['1', '2', '3', 'if (']
        self.assertEqual(
            [bool(report.errors) for report in parse_reports(sources)],
            [False, False, False, True],
        )

    def test_the_corpus_reaches_the_host_unchanged(self):
        """
        The corpus carries smart quotes, carriage returns and here-strings, all of which a code
        page or a line-ending normalization would quietly alter on the way to the host.
        """
        sources = [*asked_of_the_host(), 'say “hi”', 'line one\rline two', "'‘’‚‛'", '"“”„']
        self.assertEqual(echo(sources), sources)

    def test_a_snippet_that_is_not_in_the_corpus_is_not_executed(self):
        with self.assertRaises(OracleError):
            behaviour('Write-Output "not reviewed"')


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1OracleReportsASourceItCannotSend(Ps1OracleTest):
    """
    A source too large for one command line is refused by Windows before the host is reached, and
    the refusal names no script: it arrives as a `FileNotFoundError` that reads as if
    `powershell.exe` were missing. `OracleError` is what this module declares for a host that could
    not be run and what every caller is written against, so this reaches one too.
    """

    def test_a_source_too_large_for_one_command_line_is_an_oracle_error(self):
        oversized = 'A' * 40000
        with self.assertRaises(OracleError):
            parse_reports([oversized])


class _RecordingUnit:
    """
    A stand-in for the `dps1` unit that hands each input straight back and counts how often it was
    entered. It cannot be entered twice at once any more than the real unit can, but what is asked
    here is *when* it is entered rather than from where, which needs no threads to answer.
    """

    def __init__(self):
        self.entries = 0

    def __ror__(self, data: bytes) -> bytes:
        self.entries += 1
        return data


class TestPs1RewritingHappensBeforeAnyHostRuns(TestBase):
    """
    `rewritten_by` settles every rewrite before any host starts (see its docstring for why that
    matters), so the property to hold is that using the lookup enters the unit no further. No host
    is started, so this ratchets wherever the tests run.
    """

    def test_every_rewrite_is_computed_before_the_lookup_is_returned(self):
        unit = _RecordingUnit()
        rewritten_by(unit, ['$x = 1', '$y = 2', '$z = 3'])
        self.assertEqual(unit.entries, 3)

    def test_using_the_lookup_does_not_enter_the_unit(self):
        unit = _RecordingUnit()
        rewrite = rewritten_by(unit, ['$x = 1', '$y = 2'])
        rewrite('$x = 1')
        rewrite('$y = 2')
        rewrite('$x = 1')
        self.assertEqual(unit.entries, 2)

    def test_the_lookup_answers_what_the_unit_made_of_each_snippet(self):
        unit = _RecordingUnit()
        rewrite = rewritten_by(unit, ['$x = 1', '$y = 2'])
        self.assertEqual([rewrite('$x = 1'), rewrite('$y = 2')], ['$x = 1', '$y = 2'])


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1ParserAgreesWithWindowsPowerShell(Ps1OracleTest):

    def test_acceptance_agrees_except_where_recorded(self):
        sources = asked_of_the_host()
        disagreeing = sorted(
            source
            for source, report in zip(sources, parse_reports(sources))
            if report.accepted is has_parse_error(source)
        )
        self.assertEqual(disagreeing, sorted({**DIVERGENCES, **DEFECTS}))

    def test_every_ledger_entry_is_a_corpus_entry(self):
        listed = set(DIVERGENCES) | set(DEFECTS)
        self.assertEqual(sorted(listed - set(asked_of_the_host())), [])

    def test_no_entry_is_both_deliberate_and_a_defect(self):
        self.assertEqual(sorted(set(DIVERGENCES) & set(DEFECTS)), [])

    def test_windows_powershell_accepts_everything_we_print(self):
        """
        The fidelity law checks our output through our own parser, so a spelling both sides are
        wrong about survives it. This asks the language instead.
        """
        accepted = zip(asked_of_the_host(), parse_reports(asked_of_the_host()))
        sources = [
            source for source, report in accepted
            if report.accepted and not has_parse_error(source)
        ]
        rendered = [Ps1Synthesizer().convert(Ps1Parser(source).parse()) for source in sources]
        rejected = sorted(
            F'{source!r} -> {output!r} {report.errors}'
            for source, output, report in zip(sources, rendered, parse_reports(rendered))
            if not report.accepted
        )
        self.assertEqual(rejected, [])


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1WordSpellingAgreesWithWindowsPowerShell(Ps1OracleTest):
    """
    Whether a bare word keeps its spelling when it moves into a slot that reads a pipeline. 5.1
    answers this in the token stream, where a word it read as a command carries `CommandName`.
    """

    def _flags(self, source: str) -> dict[str, str]:
        report, = parse_reports([source])
        return {token.text: token.flags for token in report.tokens}

    def test_a_bare_word_argument_is_not_a_command_name(self):
        self.assertNotIn('CommandName', self._flags('foo a, b')['a'])

    def test_the_same_word_inside_a_bracket_is_a_command_name(self):
        self.assertIn('CommandName', self._flags('foo (a, b)')['a'])

    def test_a_comma_built_argument_of_bare_words_is_rejected_once_bracketed(self):
        self.assertEqual(parse_reports(['foo (a, b)'])[0].errors, ('MissingArgument',))

    def test_quoting_the_elements_is_what_makes_the_bracket_legal(self):
        self.assertEqual(parse_reports(["foo ('a', 'b')"])[0].errors, ())


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1DeobfuscationPreservesBehaviour(Ps1OracleTest):
    """
    The output must run and do the same thing as the input. Every other test of that compares our
    output against our own expectation of it; this one measures both on a host.

    The mode measured is the sound one, `ps1 -s`: it is the one whose output this promise is made
    about, because the trusting model the unit runs by default is documented — see
    `refinery.lib.scripts.ps1.options.Ps1DeobfuscationOptions.trust_eval` — to assume that code
    the analysis cannot read touches nothing, and what it drops rather than keep is that model's
    cost and not a defect of the rewrite.
    """

    def test_each_claim_does_what_is_recorded_and_each_output_behaves_like_its_input(self):
        """
        Each snippet runs once for both questions: whether a claim writes what `CLAIM_TRANSCRIPTS`
        records, which `TestPs1CorruptionLedgerRestsOnMeasuredBeliefs` stands for, and whether the
        output does what the snippet does. The output is compared with the snippet as measured in
        this run, so a host that answers differently from the record fails only the first question.
        """
        snippets = (*corpus.BEHAVIOURS, *corpus.CLAIMS)
        measured = what_each_snippet_writes()
        with self.subTest(law='every belief about what a script does is what powershell does'):
            self.assertEqual({claim: measured[claim] for claim in corpus.CLAIMS}, CLAIM_TRANSCRIPTS)
        deobfuscated = rewritten_by(self.ldu('dps1', strict=True), snippets)
        rewritten = [snippet for snippet in snippets if deobfuscated(snippet) != snippet]
        changed = sorted(
            snippet
            for snippet, after in zip(rewritten, behaviours(rewritten, deobfuscated))
            if after != measured[snippet]
        )
        with self.subTest(law='the output behaves like the input'):
            self.assertEqual(changed, sorted({**BEHAVIOUR_DEFECTS, **BEHAVIOUR_DIVERGENCES}))

    def test_every_behaviour_defect_is_a_snippet_that_is_run(self):
        self.assertEqual(sorted(set(BEHAVIOUR_DEFECTS) - corpus.executable()), [])

    def test_every_behaviour_divergence_is_a_snippet_that_is_run(self):
        self.assertEqual(sorted(set(BEHAVIOUR_DIVERGENCES) - corpus.executable()), [])

    def test_no_behaviour_entry_is_both_deliberate_and_a_defect(self):
        self.assertEqual(sorted(set(BEHAVIOUR_DIVERGENCES) & set(BEHAVIOUR_DEFECTS)), [])


#: The defects the preserving model heals, which the class below measures the output of. Each is a
#: write the analysis does not read — a `Remove-Item` over every name the drive holds — between a
#: store and a read of the same name: that model keeps both the store and the read, so the write the
#: snippet makes is the one the output makes. The .NET method row of the same group is not among
#: them, for the model never sees that write at all: the name it writes is read as never written,
#: and the ambient default answers in either model. A `Set-Content` onto a name is read as a write
#: in either model, so the row that carries it is no defect at all.
PRESERVED_ENVIRONMENT_HEALS: frozenset[str] = frozenset({
    "$env:zq = 'ab'; Remove-Item env:*; Write-Output ($env:zq + 1)",
})


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1DeobfuscationPreservesTheEnvironmentInterface(Ps1OracleTest):
    """
    The same promise as `TestPs1DeobfuscationPreservesBehaviour`, made of the mode that keeps the
    environment as the script's interface: `dps1 -e`. That model keeps every `$env:` store and every
    read of a stored name, so the defects it heals are the ones whose rewrite drops a write a
    command the analysis does not read makes, and the rest of the defect table stays its cost.
    """

    def test_each_output_behaves_like_its_input(self):
        snippets = (*corpus.BEHAVIOURS, *corpus.CLAIMS)
        measured = what_each_snippet_writes()
        deobfuscated = rewritten_by(self.ldu('dps1', strict=True, env=True), snippets)
        rewritten = [snippet for snippet in snippets if deobfuscated(snippet) != snippet]
        changed = sorted(
            snippet
            for snippet, after in zip(rewritten, behaviours(rewritten, deobfuscated))
            if after != measured[snippet]
        )
        expected = (
            set(BEHAVIOUR_DEFECTS) | set(BEHAVIOUR_DIVERGENCES)
        ) - PRESERVED_ENVIRONMENT_HEALS
        self.assertEqual(changed, sorted(expected))

    def test_every_healed_environment_defect_is_a_defect_of_the_folding_model(self):
        self.assertEqual(sorted(PRESERVED_ENVIRONMENT_HEALS - set(BEHAVIOUR_DEFECTS)), [])


#: The corpus snippets the tool emits unchanged. See `TestPs1EverySnippetIsStillRewritten`.
UNREWRITTEN_SNIPPETS: frozenset[str] = frozenset({
    "Write-Host ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SGVs!bG8=')))",
    "[Text.Encoding]::ASCII.GetString([byte[]](80, 300))",
    'Write-Host --% a $b; Write-Host c',
})


class TestPs1EverySnippetIsStillRewritten(TestBase):
    """
    The differential above runs only the snippets the tool rewrites, so a snippet it stops rewriting
    leaves that comparison rather than failing it — and leaving it reads exactly like the defect
    being fixed. This closes that direction, and needs no host to do it, so it ratchets on a machine
    where every other test in this file is skipped. It rewrites in the same sound mode the
    differential measures, so that the population it ratchets is the population the differential
    runs.

    What it does not close is a snippet the tool rewrites *less*. Nearly every snippet here is
    changed by the console strip alone, so the emitted text differs from the source whether or not
    the name a refusal was about was resolved. A refusal that narrowed rather than stopped the
    rewrite is caught by the differential where the snippet's behaviour changes and by
    `test_aliases.py` where it does not.
    """

    def test_every_corpus_snippet_is_rewritten(self):
        unit = self.ldu('dps1', strict=True)
        untouched = frozenset(
            snippet for snippet in (*corpus.BEHAVIOURS, *corpus.CLAIMS)
            if bytes(snippet.encode('utf8') | unit).decode('utf8') == snippet
        )
        self.assertEqual(sorted(untouched), sorted(UNREWRITTEN_SNIPPETS))

    def test_every_corpus_snippet_is_rewritten_by_the_environment_preserving_model(self):
        """
        The same ratchet for `dps1 -e`, whose refusals are the wider set: a read of a stored `$env:`
        name is kept there where the sound mode folds it, so a defect in that rule would leave a
        snippet standing that the mode above rewrites.
        """
        unit = self.ldu('dps1', strict=True, env=True)
        untouched = frozenset(
            snippet for snippet in (*corpus.BEHAVIOURS, *corpus.CLAIMS)
            if bytes(snippet.encode('utf8') | unit).decode('utf8') == snippet
        )
        self.assertEqual(sorted(untouched), sorted(UNREWRITTEN_SNIPPETS))


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1ValueTypesRestOnMeasuredBeliefs(Ps1OracleTest):
    """
    What a value's type is, and what an operation produces, asked of the host rather than assumed.
    The unit answers both from tables and rules we wrote, so every other test of them agrees with us
    wherever we are wrong; these do not.

    The two questions are kept apart. The table this class stands for is a measurement and not a
    comparison: `TestPs1DeobfuscationPreservesValueTypes` runs each row once and asks of it whether
    it does what `TYPE_TRANSCRIPTS` records, apart from asking whether the unit's output does it too.
    """

    def test_a_char_and_a_one_character_string_are_told_apart(self):
        """
        The comparison the table alone does not make. Every witness in it is a transcript line, and
        a harness that had stopped reporting the type would make a Char and a String read alike —
        which is the defect the whole table is about, so it would pass unremarked.
        """
        measured = behaviours([
            '$t = [char]65; Write-Output (,$t); Write-Output $t',
            "$t = ('A').ToUpper(); Write-Output (,$t); Write-Output $t",
            "Write-Output ([char]65 -is [char]); Write-Output ('A' -is [char])",
        ])
        self.assertEqual(
            [measured[0][0], measured[1][0], measured[2][0], measured[2][1]],
            [
                'OUT\tSystem.Char\tA',
                'OUT\tSystem.String\tA',
                'OUT\tSystem.Boolean\tTrue',
                'OUT\tSystem.Boolean\tFalse',
            ],
        )


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1DeobfuscationPreservesValueTypes(Ps1OracleTest):
    """
    The same promise `TestPs1DeobfuscationPreservesBehaviour` checks, over the rows written to make
    a type observable. They are quantified separately and ledgered separately because they share a
    few root causes rather than being independent defects, and because three of those causes are
    not about types at all — see `TYPE_DEFECTS`.
    """

    def test_each_row_does_what_is_recorded_and_its_output_does_the_same(self):
        """
        Each row runs once for both questions: whether it writes what `TYPE_TRANSCRIPTS` records,
        which `TestPs1ValueTypesRestOnMeasuredBeliefs` stands for, and whether the output does what
        the row does. The output is compared with the row as measured in this run, so a host that
        answers differently from the record fails only the first question.
        """
        rows = corpus.TYPES
        measured = dict(zip(rows, behaviours(rows)))
        with self.subTest(law='every belief about a value type is what powershell does'):
            self.assertEqual(measured, TYPE_TRANSCRIPTS)
        rewrite = rewritten_by(self.ldu('dps1', strict=True), rows)
        changed = sorted(
            row for row, after in zip(rows, behaviours(rows, rewrite))
            if after != measured[row]
        )
        with self.subTest(law='the output behaves like the row'):
            self.assertEqual(changed, sorted(TYPE_DEFECTS))

    def test_every_type_defect_is_a_row_that_is_run(self):
        self.assertEqual(sorted(set(TYPE_DEFECTS) - set(corpus.TYPES)), [])

    def test_no_row_is_ledgered_as_both_a_type_defect_and_a_behaviour_defect(self):
        self.assertEqual(sorted(set(TYPE_DEFECTS) & set(BEHAVIOUR_DEFECTS)), [])


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1CorruptionLedgerRestsOnMeasuredBeliefs(Ps1OracleTest):
    """
    `test_corruptions.py` states in prose what 5.1 does with each of its scripts, measured once by
    hand. These re-derive those statements from a running host, so that a belief the ledger rests on
    cannot quietly stop being true — or turn out never to have been.

    Where a belief states a possibility rather than an outcome — "the string `Invoke-Expression`
    runs *may* carry a write" — its own script leaves the mechanism open and a host has nothing to
    answer. Such a belief is measured through a witness that makes the mechanism happen instead,
    which is what the last four entries of `corpus.CLAIMS` are for.

    Two beliefs are reachable no other way and are left as the ledger states them. That
    `Invoke-Command -ComputerName` runs its block on another machine cannot be shown without one.
    That a native program receives `-in` as text rather than as an abbreviated parameter name cannot
    be shown without running the program: what is measured here is the tokenizer half of it, that
    the spelling reaches the command unaltered.

    What each script writes is asked by `TestPs1DeobfuscationPreservesBehaviour`, which runs each
    script once and asks of it whether it writes what `CLAIM_TRANSCRIPTS` records, apart from
    asking whether the unit's output writes it too.
    """

    def test_every_belief_about_where_a_command_name_ends_is_where_powershell_ends_it(self):
        measured = dict(zip(corpus.NAMES, command_names(corpus.NAMES)))
        self.assertEqual(measured, COMMAND_NAMES)

    def test_a_keyword_joined_to_more_text_is_not_the_keyword(self):
        """
        The comparison the ledger's claim rests on, which a table of command names alone does not
        make: `exit` is a keyword and produces no command name at all, and `Exit-PSSession` is a
        command name, so the two are not read the same way.
        """
        measured = dict(zip(corpus.NAMES, command_names(corpus.NAMES)))
        self.assertEqual(
            (measured['exit 1'], measured['Exit-PSSession']),
            ((), ('Exit-PSSession',)),
        )


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1CommandTablesRestOnMeasuredBeliefs(Ps1OracleTest):
    """
    `refinery.lib.scripts.ps1.data` holds the host's alias and cmdlet tables, captured once and
    edited by hand since. Which names those tables contain is the premise every command resolution
    rests on, and an entry the host does not have is not a harmless surplus: nothing in ordinary
    name lookup beats an alias, so an invented alias takes a name away from the function or the
    implicit `Get-` retry 5.1 would have given it.

    These ask the host what it actually binds. They are the only scripts in the corpus written to
    depend on the machine, and the machine they depend on is a Windows PowerShell 5.1 installation,
    which is the oracle's subject.

    That subject is the *default* set a clean 5.1 defines, which is what a resolver can model. A
    particular installation may carry more — a module a runner preinstalls exports an alias into the
    session — and a name bound there but nowhere a clean host reaches is that installation's surplus,
    not the table's omission. So the belief the class enforces is one-directional: every binding the
    table claims, the host must have; what the host binds beyond them, it is free to.
    """

    def test_every_binding_the_table_claims_the_host_also_binds(self):
        """
        Every binding the table claims — an alias it resolves, a cmdlet it has, a command whose type
        it names — the host must still have; a binding the table claims and the host lacks is the
        invented one this class exists to catch.
        """
        measured = dict(zip(corpus.TABLES, behaviours(corpus.TABLES)))
        claimed = claimed_bindings(TABLE_TRANSCRIPTS)
        self.assertEqual({name: measured[name] for name in claimed}, claimed)

    def test_a_name_the_host_binds_is_not_measured_like_one_it_does_not(self):
        """
        The comparison the table alone does not make. Every disputed name answers the same way, so
        without a name the host does bind standing beside them, a probe that had stopped working
        would read as the host binding nothing.
        """
        measured = behaviours(['Get-Alias iex', 'Get-Alias item'])
        self.assertEqual(
            [line.split('\t')[0] for transcript in measured for line in transcript],
            ['OUT', 'ERROR'],
        )

    def test_the_aliases_no_module_defines_are_the_ones_the_data_holds(self):
        measured = behaviour(corpus.MODULELESS_ALIAS_LISTING)
        self.assertEqual(
            sorted(line.split('\t')[-1] for line in measured),
            sorted(data.MODULELESS_ALIASES),
        )


class TestPs1CommandTableCheckIsASubsetNotAnEquality(TestBase):
    """
    What `claimed_bindings` selects, and so which way the command-table oracle can fail, decided on
    the table's own shape without a host. The oracle enforces one direction — every binding the
    table claims, the host has — so an installation that binds a name the table calls unbound does
    not fail it, while the table claiming a binding the host lacks still does. This is the property
    that keeps a runner's preinstalled alias from reading as a fault in a table that maps the
    default set, without letting an invented alias through.
    """

    def test_a_host_binding_a_name_the_table_calls_unbound_is_tolerated(self):
        unbound = next(
            name for name, transcript in TABLE_TRANSCRIPTS.items()
            if not transcript[0].startswith('OUT')
        )
        measured = dict(TABLE_TRANSCRIPTS)
        measured[unbound] = ('OUT\tSystem.Management.Automation.AliasInfo\tsurplus',)
        claimed = claimed_bindings(TABLE_TRANSCRIPTS)
        self.assertEqual([name for name in claimed if measured[name] != claimed[name]], [])

    def test_a_binding_the_table_claims_the_host_lacks_is_caught(self):
        invented = next(
            name for name, transcript in TABLE_TRANSCRIPTS.items()
            if transcript[0].startswith('OUT')
        )
        measured = dict(TABLE_TRANSCRIPTS)
        measured[invented] = _NO_SUCH_ALIAS
        claimed = claimed_bindings(TABLE_TRANSCRIPTS)
        self.assertEqual([name for name in claimed if measured[name] != claimed[name]], [invented])


#: The assemblies the capture loaded before it resolved a single type, read from the capture's own
#: seed file so the scan's session and the collected surface stay in step by construction rather
#: than by a hand-copied list.
_SEED_ASSEMBLIES = json.loads(
    pathlib.Path(__file__).resolve().parents[4].joinpath('refinery', 'pwsh-seeds.json').read_text(encoding='utf-8')
)['assemblies']

#: Scans the collected static surface for generic methods whose signatures are fully concrete —
#: parameters no generic parameter or by-reference appears in, and a return the same. The payload
#: is the batch of collected type names, and each name is resolved the way the capture resolved its
#: own: the assemblies the capture seeded are loaded first, and a name bare `GetType` cannot find
#: is probed for in the loaded assemblies. A name that still resolves to nothing is reported, not
#: skipped — a scan that silently skipped part of the collected surface would be a pin over only
#: part of what the fold reads.
_GENERIC_SCAN_SCRIPT = R'''
$ErrorActionPreference = 'Stop'
@SEEDS@
$blob = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('@PAYLOAD@'))
$names = ConvertFrom-Json $blob
foreach ($name in $names) {
    $type = [Type]::GetType($name)
    if ($null -eq $type) {
        foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) {
            $type = $assembly.GetType($name, $false)
            if ($null -ne $type) { break }
        }
    }
    if ($null -eq $type) { Write-Output "UNRESOLVED $name"; continue }
    foreach ($method in $type.GetMethods([System.Reflection.BindingFlags]'Static, Public')) {
        if (-not $method.IsGenericMethodDefinition) { continue }
        $concrete = $true
        foreach ($parameter in $method.GetParameters()) {
            if ($parameter.ParameterType.ContainsGenericParameters) { $concrete = $false; break }
            if ($parameter.ParameterType.IsByRef) { $concrete = $false; break }
        }
        if ($method.ReturnType.ContainsGenericParameters) { $concrete = $false }
        if ($concrete) { Write-Output "$($type.FullName)::$($method.Name)" }
    }
}
'''.replace(
    '@SEEDS@',
    ' '.join(F"try {{ Add-Type -AssemblyName '{name}' }} catch {{ }}" for name in _SEED_ASSEMBLIES),
)


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1CuratedMethodTablesRestOnMeasuredBeliefs(Ps1OracleTest):
    """
    The curated member tables the reflection fold reads, asked of the host rather than trusted.
    The generic deny-table names the generic methods whose signatures are fully concrete —
    exactly the set no spelling-based guard can see — so the live scan and the table are
    compared as sets and a difference fails in either direction. The non-null vouch is pinned
    the other way, by the corpus rows above: `corpus.TYPES` calls the vouched member and the
    transcript records the return type and the value.
    """

    def test_the_generic_methods_with_concrete_signatures_are_the_ones_the_table_names(self):
        def scan(batch):
            encoded = json.dumps(list(batch), separators=oracle._JSON_SEPARATORS)
            payload = base64.b64encode(encoded.encode('utf-8')).decode('ascii')
            return oracle.run(_GENERIC_SCAN_SCRIPT.replace('@PAYLOAD@', payload)).output

        found = set()
        unresolved = set()
        batches = list(oracle._batches(data.collected_type_names()))
        with concurrent.futures.ThreadPoolExecutor(max_workers=oracle._HOSTS_AT_ONCE) as pool:
            outputs = list(pool.map(scan, batches))
        for output in outputs:
            for line in output.splitlines():
                if line.startswith('UNRESOLVED '):
                    unresolved.add(line.partition(' ')[2])
                    continue
                type_name, _, member = line.partition('::')
                found.add((type_name, member.lower()))
        named = {
            (type_key.definition, member)
            for type_key, member in data.CONCRETE_GENERIC_METHODS
        }
        self.assertEqual(unresolved, set())
        self.assertEqual(found, named)


@unittest.skipIf(windows_powershell() is None, 'Windows PowerShell is not available')
class TestPs1CallFactsRestOnMeasuredBeliefs(Ps1OracleTest):
    """
    The rows the call facts rest on, asked of the host rather than trusted, and their deobfuscation
    held against what each row does.
    """

    def test_each_row_does_what_is_recorded_and_its_output_does_the_same(self):
        rows = corpus.CALLS
        measured = dict(zip(rows, behaviours(rows)))
        with self.subTest(law='every belief about a call is what powershell does'):
            self.assertEqual(measured, CALL_TRANSCRIPTS)
        rewrite = rewritten_by(self.ldu('dps1', strict=True), rows)
        changed = sorted(
            row for row, after in zip(rows, behaviours(rows, rewrite))
            if after != measured[row]
        )
        with self.subTest(law='the output behaves like the row'):
            self.assertEqual(changed, [])


class TestPs1EveryCallFactRestsOnMeasuredRows(TestBase):
    """
    A call fact is a claim about 5.1, and the transcripts hold what 5.1 was measured to do on the
    rows it names. Each fact names rows, each row is one the oracle tests run, and the rows of a
    fact that says the call cannot fail recorded no error and the type the fact says it hands back.
    """

    @staticmethod
    def _key(fact: data.CallFact) -> tuple[str, str]:
        return ('' if fact.owner is None else str(fact.owner), fact.name)

    def test_every_fact_names_its_rows(self):
        facts = {self._key(fact) for facts in data.CALL_FACTS.values() for fact in facts}
        self.assertEqual(sorted(facts), sorted(CALL_FACT_WITNESSES))

    def test_every_row_a_fact_names_is_run(self):
        for rows in CALL_FACT_WITNESSES.values():
            for row in rows:
                with self.subTest(row):
                    self.assertIn(row, (*corpus.CALLS, *corpus.TYPES))
                    self.assertIn(row, {**CALL_TRANSCRIPTS, **TYPE_TRANSCRIPTS})

    def test_the_rows_of_a_call_that_cannot_fail_record_no_error_and_its_return(self):
        for facts in data.CALL_FACTS.values():
            for fact in facts:
                if fact.fails:
                    continue
                for row in CALL_FACT_WITNESSES[self._key(fact)]:
                    with self.subTest(row):
                        transcript = {**CALL_TRANSCRIPTS, **TYPE_TRANSCRIPTS}[row]
                        self.assertEqual([line for line in transcript if line.startswith(('ERROR', 'THROW'))], [])
                        if fact.returns is not None and str(fact.returns) != 'System.Void':
                            self.assertTrue(any(str(fact.returns) in line for line in transcript))

    def test_every_type_a_call_that_cannot_fail_is_handed_was_measured(self):
        """
        A row that hands a call a value of each type writes the type's name before the call, so
        every type a fact covers, and the type of the value a method fact is called on, is one some
        row of the fact handed it.
        """
        for facts in data.CALL_FACTS.values():
            for fact in facts:
                if fact.fails:
                    continue
                handed = {
                    str(type_name)
                    for covered in fact.arguments or () if not isinstance(covered, str)
                    for type_name in covered
                }
                if fact.kind is data.CallKind.INSTANCE and fact.owner is not None:
                    handed.add(str(fact.owner))
                written = {
                    line.split('\t')[-1]
                    for row in CALL_FACT_WITNESSES[self._key(fact)]
                    for line in {**CALL_TRANSCRIPTS, **TYPE_TRANSCRIPTS}[row]
                    if line.startswith('OUT\tSystem.String\t')
                }
                with self.subTest(fact.name):
                    self.assertEqual(sorted(handed - written), [])


class TestPs1NoCorpusTableListsTheSameScriptTwice(TestBase):
    """
    A duplicated row costs a host process and fails nothing: every transcript above is compared as
    `dict(zip(table, behaviours(table)))`, and a dict keyed by the source keeps one of the two rows
    and throws the second measurement away. `SNIPPETS` is not one of these tables and is left out by
    being a dict rather than a sequence: it is keyed by node class, and a script that witnesses two
    of them is written under both on purpose.

    The tables are found rather than listed, so that one added to the corpus is guarded from the day
    it is written, and the names found are pinned below, so that finding none cannot pass for
    finding no duplicate.
    """

    def _tables(self) -> dict[str, tuple[str, ...]]:
        return {
            name: value
            for name, value in vars(corpus).items()
            if not name.startswith('_')
            and isinstance(value, tuple)
            and all(isinstance(row, str) for row in value)
        }

    def test_the_tables_found_are_the_ones_the_corpus_publishes(self):
        self.assertEqual(sorted(self._tables()), [
            'BEHAVIOURS',
            'BOUNDARIES',
            'CALLS',
            'CLAIMS',
            'DISPATCH',
            'NAMES',
            'PROBES',
            'SPELLINGS',
            'TABLES',
            'TYPES',
        ])

    def test_no_table_lists_the_same_script_twice(self):
        repeated = {}
        for name, table in self._tables().items():
            rows = sorted(row for row, count in Counter(table).items() if count > 1)
            if rows:
                repeated[name] = rows
        self.assertEqual(repeated, {})
