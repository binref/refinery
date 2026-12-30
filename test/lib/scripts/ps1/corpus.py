"""
The PowerShell the ps1 tests are quantified over, and the only PowerShell that may be *run* by a
real 5.1 host. Parsing is a weaker thing to ask of a host and other modules add sources to it;
running is not, and `executable()` below is the whole of what may be run.

Every entry here is hand-authored, but for the rows of `DISPATCH`, which a renderer wrote out once
from hand-written shapes and which stand here as literal text like every other row. Nothing is read
from disk, downloaded, or derived from a sample, and this module imports nothing from `test`, so it
cannot reach the sample store even indirectly. That is what makes it safe to feed to `refinery`'s
5.1 oracle.

`BEHAVIOURS`, `CALLS`, `CLAIMS`, `DISPATCH`, `TABLES` and `TYPES` are held to a stricter rule than
the rest, because they are the only things that are executed. Each entry must be synthetic, small
and safe: written by hand for the purpose, short enough to take in at a glance, and doing nothing
beyond printing — no network, no file writes, no process creation, no persistent environment or
registry change, no dependence on the state of the machine.
`refinery.test.lib.scripts.ps1.oracle.behaviour` refuses anything that is not listed in one of
them, so adding an entry is the review step.

`TABLES` is the one exception to the last of those, and it is an exception on purpose rather than a
relaxation: those entries read the command tables of a Windows PowerShell 5.1 installation, which is
the oracle's whole subject. The rule they are still held to is the rest of it, and the reasoning for
the exception is recorded where they are defined.

A `$env:` assignment is admitted under that rule and a registry write is not, because the two do
different things: `$env:z = '7'` writes a variable of the host process, which is discarded when it
exits, and is therefore exactly as short-lived as `$x = '7'`. The two-argument
`[Environment]::SetEnvironmentVariable` writes the process alone and is admitted for the same
reason; the three-argument form with a `Machine` or `User` target writes the registry and is not.
Nothing here may write an environment that outlives the process.
"""
from __future__ import annotations

import inspect

#: One script per node class, written by hand rather than generated, and kept minimal so that a
#: failure names the construct it is about. Where a node has a child list, the snippet fills it
#: with two entries: the fidelity generator truncates from there, and a rendering that is only
#: correct at the cardinality its author had in mind is what that is looking for.
SNIPPETS: dict[str, str] = {
    'Block'                   : 'if ($a) { 1 }',
    'Ps1ArrayExpression'      : '@(1, 2)',
    'Ps1ArrayLiteral'         : '$x = 1, 2',
    'Ps1AssignmentExpression' : '$x = 1',
    'Ps1Attribute'            : 'function f { [CmdletBinding()] param($a) }',
    'Ps1BinaryExpression'     : '1 + 2',
    'Ps1BreakStatement'       : 'while ($a) { break }',
    'Ps1CastExpression'       : '[int]$x',
    'Ps1CatchClause'          : 'try { 1 } catch [A], [B] { 2 } catch { 3 }',
    'Ps1ClassDefinition'      : 'class C : B { [int] $P; [void] M() { 1 } }',
    'Ps1CommandArgument'      : 'Get-Item -Path a b',
    'Ps1CommandInvocation'    : 'Get-Item a b',
    'Ps1ContinueStatement'    : 'while ($a) { continue }',
    'Ps1DataSection'          : 'data d { 1 }',
    'Ps1DoLoop'               : 'do { 1 } while ($a)',
    'Ps1EnumDefinition'       : 'enum E { A = 1; B = 2 }',
    'Ps1EnumMember'           : 'enum E { A = 1; B = 2 }',
    'Ps1ExitStatement'        : 'exit 1',
    'Ps1ExpandableHereString' : inspect.cleandoc("""
        @"
        a$b
        "@
    """),
    'Ps1ExpandableString'     : '"a$b c"',
    'Ps1ExpressionStatement'  : '1',
    'Ps1FileRedirection'      : 'a > b',
    'Ps1ForEachLoop'          : 'foreach ($i in $a) { 1 }',
    'Ps1ForLoop'              : 'for ($i = 0; $i -lt 2; $i++) { 1 }',
    'Ps1FunctionDefinition'   : 'function f { 1 }',
    'Ps1HashLiteral'          : '@{ a = 1; b = 2 }',
    'Ps1HereString'           : inspect.cleandoc("""
        @'
        abc
        '@
    """),
    'Ps1IfStatement'          : 'if ($a) { 1 } elseif ($b) { 2 } else { 3 }',
    'Ps1IndexExpression'      : '$x[0]',
    'Ps1InputRedirection'     : 'a < b',
    'Ps1IntegerLiteral'       : '1',
    'Ps1InvokeMember'         : '$x.Substring(1, 2)',
    'Ps1MemberAccess'         : '$x.Length',
    'Ps1MergingRedirection'   : 'a 2>&1',
    'Ps1MethodMember'         : 'class C { [void] M() { 1 } }',
    'Ps1ParamBlock'           : 'function f { param($a, $b) }',
    'Ps1ParameterDeclaration' : 'function f { param([int] $a, $b) }',
    'Ps1ParenExpression'      : '(1)',
    'Ps1Pipeline'             : 'a | b',
    'Ps1PipelineElement'      : 'a | b',
    'Ps1PropertyMember'       : 'class C { [int] $P }',
    'Ps1RangeExpression'      : '1..2',
    'Ps1RealLiteral'          : '1.5',
    'Ps1ReturnStatement'      : 'return 1',
    'Ps1Script'               : '1',
    'Ps1ScriptBlock'          : '{ 1; 2 }',
    'Ps1StringLiteral'        : "'a'",
    'Ps1SubExpression'        : '$(1; 2)',
    'Ps1SwitchStatement'      : 'switch ($a) { 1 { "x" } default { "y" } }',
    'Ps1ThrowStatement'       : 'throw 1',
    'Ps1TrapStatement'        : 'trap [E] { 1 }',
    'Ps1TryCatchFinally'      : 'try { 1 } catch { 2 } finally { 3 }',
    'Ps1TypeExpression'       : 'function f { param([int] $a) }',
    'Ps1UnaryExpression'      : '-not $x',
    'Ps1Variable'             : '$x',
    'Ps1VerbatimArgument'     : 'Write-Output 2>&1 --% a  "b | $c" # $d | Out-String',
    'Ps1WhileLoop'            : 'while ($a) { 1 }',
}

#: Constructs we hold an open question about, asked of the oracle directly. A question that has been
#: settled stays here: it is what keeps the answer from drifting when the parser changes.
PROBES: tuple[str, ...] = (
    '()',
    '1 + ()',
    '$a.Length ()',
    'a < b',
    'echo a < b',
    '$x > out.txt',
    'do { 1 }',
    'try { 1 }',
    '$x = ,',
    '@()',
    ',1',
    '$x = ,1',
)

#: Where one token ends and the next begins. 5.1 decides this from the character after a token
#: rather than from the grammar, so a construct that is plainly an expression in one slot is one
#: word in another, and no amount of reasoning about what a script *means* finds the boundary.
#:
#: Two subjects, and the second is the reason the first cannot be repaired alone. A dash in an
#: argument slot never signs a numeral, so `f -1` passes the string; and a numeral swallows a
#: trailing dot, so `3.ToString` is one word while `3..5` counts from three and `0xFF.GetType()`
#: reads the member.
#:
#: Each spelling that ends a numeral for a reason other than the dot is asked separately —
#: hexadecimal, real, exponent, type suffix, multiplier — and the same words are asked again in an
#: argument slot, where none of them reads a member and the numeral is one word with what follows.
#:
#: A sign is asked of the same boundary, because a numeral that carries one is a receiver like any
#: other value and the whole of what follows binds to it: `-1kb.GetType()` reads the member of
#: minus one kilobyte, `- 1kb.GetType()` negates what one kilobyte answers, and `--1kb.GetType()`
#: is the decrement operator. The three differ only in where a space stands, and no two of them are
#: the same program.
BOUNDARIES: tuple[str, ...] = (
    'f -1',
    'f -1.5',
    'f -.5',
    'f -1kb',
    'f -0xFF',
    'f -1x',
    'f -1L',
    'f -1e3',
    'f -',
    'f - x',
    'f -$x',
    'f --1',
    'f -Recurse',
    'f -_1',
    'f -?',
    'f 1,-2',
    'f -Name -2',
    'f @(-2)',
    'f (1,-2)',
    'f 3.',
    'f 3..5',
    'f 0xFF.GetType',
    '$x = -1',
    '$x = 3.ToString()',
    '$x = 3.GetType',
    '$x = 3..5',
    '$x = 3...5',
    '$x = 3[0]',
    '$x = 3.5.ToString()',
    '$x = 0xFF.GetType()',
    '$x = 1kb.GetType()',
    '$x = 1e3.GetType()',
    '$x = 1L.GetType()',
    '$x = -1kb.GetType()',
    '$x = -0xFF.GetType()',
    '$x = -1.5.GetType()',
    '$x = - 1kb.GetType()',
    '$x = - -1kb.GetType()',
    '$x = 0b1010',
    '$x = 1_000',
    '$x = 0xFF_FF',
    '$x = 1dkb',
    '$x = 1.5L',
    '$x = 1k',
    '$x = 1e3.5',
    '$x = $y.5',
    '$x = (1).5',
    '$x = $y.5.6',
    '$x = $y[0].5',
    'f $y.5',
    'f $y[0]',
    'f $y[-1]',
    'f $y.',
    'f 1e3.5',
)

#: How a word may be written where a command name is read, and where a value is: whether a bare
#: word keeps its spelling when it moves into a slot that reads a pipeline — and 5.1 answers it in
#: the token stream rather than the tree.
SPELLINGS: tuple[str, ...] = (
    'Get-Item a',
    "Get-Item 'a'",
    'Get-Item "a"',
    'foo a, b',
    "foo 'a', 'b'",
    'foo (a, b)',
    "foo ('a', 'b')",
    '$x = a, b',
    "$x = 'a', 'b'",
    '(a)',
    "('a')",
    '$x = (a)',
    'New-Object IO.MemoryStream(,$b)',
)

#: The constructs a deobfuscation is asked to preserve the behaviour of. Read the rule in this
#: module's own documentation before adding one: synthetic, small, safe. Each is written so that its
#: whole behaviour is what it prints, because a differential that compares output cannot see an
#: effect that produces none — `$x = 5` and a rewrite that dropped it look alike, `$x = 5; $x` does
#: not.
#:
#: The transcript drops an error's message and target, so two `CommandNotFoundException`s read
#: alike: a witness has to differ in the kind or the count of the lines it writes, which is what the
#: `Write-Output` against `Write-Host` pairs below are for — one writes to the success stream and
#: the other to the information stream. A witness may not name `Get-Date` or the working directory
#: for the same reason a snippet may not depend on the state of the machine.
#:
#: Not every question about the alias table can be asked here. `Import-Alias` reads a CSV, and a
#: corpus entry may not create one, so what it does to the table is a question for a model-level
#: test rather than for a host.
BEHAVIOURS: tuple[str, ...] = (
    "'a' + 'b'",
    "'{0}-{1}' -f 'a', 'b'",
    "$x = 'hello'; $x",
    "$Et = 5; Write-Output (Get-Item 'Variable:E*t').Value",
    "$m = [string] | Get-Member -Static | Where-Object { $_.Name -ilike 'Conc?t' }; $m.MemberType",
    "('a', 'b', 'c') -join ''",
    "[string]::Join('', ('a', 'b'))",
    "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('aGk='))",
    "[Text.Encoding]::ASCII.GetString([byte[]]@([char]80, [char]85))",
    "[Text.Encoding]::ASCII.GetString(@([char]80, [char]85))",
    "[Text.Encoding]::ASCII.GetString([char[]]@([char]80, [char]85))",
    '[Text.Encoding]::ASCII.GetString(72)',
    '[Text.Encoding]::ASCII.GetString([char]72)',
    "[Text.Encoding]::ASCII.GetString('80')",
    "[Text.Encoding]::ASCII.GetString(@('80', '85'))",
    '[Text.Encoding]::ASCII.GetString($null)',
    '[Text.Encoding]::ASCII.GetString($true)',
    '[Text.Encoding]::ASCII.GetString([byte[]](80, 300))',
    '[BitConverter]::ToString(@([char]255, [char]15))',
    '[BitConverter]::ToString(@(1.5))',
    '[BitConverter]::ToString(@($null))',
    "$n = [char]79+[char]117+[char]116+[char]112+[char]117+[char]116; Write-Output $n",
    "$n = [char]79+[char]117+[char]116+[char]112+[char]117+[char]116; iex ('Write-' + $n + ' zzq')",
    "$w = [Text.Encoding]::ASCII.GetString([byte[]]@([char]116,[char]101,[char]115,[char]116)); "
    "iex ('Write-Output ' + $w)",
    "$n = [char]79+[char]117+[char]116; "
    "iex ('Write-' + $n + ' a'); iex ('Write-' + $n + ' b'); iex ('Write-' + $n + ' c')",
    "iex ('Write-Output ' + '''*.exe'',exe')",
    "iex ('Write-Output ' + '$env:ProgramFiles')",
    "$n = [char]79+[char]117+[char]116+[char]112+[char]117+[char]116; "
    "$w = [Text.Encoding]::ASCII.GetString([byte[]]@([char]116,[char]101,[char]115,[char]116)); "
    "iex ('Write-' + $n + ' -InputObject $env:ProgramFiles'); "
    "iex ('Write-' + $n + ' -InputObject ' + $w); "
    "iex ('Write-' + $n + ' -InputObject ''*.exe'',exe'); "
    "iex ('Write-' + $n + ' -InputObject NeverSend')",
    "if ($true) { 'yes' } else { 'no' }",
    '1..3 | ForEach-Object { $_ * 2 }',
    '$a = 1; $b = 2; $a + $b',
    "'ABC'.ToLower()",
    "$x = @('a', 'b'); $x[1]",
    "switch ('b') { 'a' { 'first' } 'b' { 'second' } }",
    "$h = @{ k = 'v' }; $h['k']",
    "[int]'42' + 1",
    "'a' * 3",
    "$null -eq $undefined",
    "Write-Host 'a'; return; Write-Host 'b'",
    "try { return } finally { Write-Host 'f' }",
    "try { throw 'x' } catch { 'caught' }",
    "&('Write' + '-Output') 'indirect'",
    "$s = 'abc'; $s.Substring(1, 2)",
    "'a{0}c' -f 'b'",
    "function echo { 'from-function' }; echo 'from-alias'",
    "zzq 'early'; Set-Alias zzq Write-Output",
    'try { zzqfoo =5 } catch {}; $v = Get-Variable Error; Write-Host $v.Value.Count',
    "try { [void]$undefzz; Write-Host 'quiet' } catch { Write-Host 'caught' }",
    "Set-StrictMode -Version 1; try { [void]$undefzz; Write-Host 'quiet' } catch { Write-Host 'caught' }",
    "Set-PSDebug -Strict; try { [void]$undefzz; Write-Host 'quiet' } catch { Write-Host 'caught' }",
    "function f { Set-PSDebug -Strict }; f; try { [void]$undefzz; Write-Host 'quiet' } catch { Write-Host 'caught' }",
    "function f { Set-StrictMode -Version 1 }; f; try { [void]$undefzz; Write-Host 'quiet' } catch { Write-Host 'caught' }",
    'function f { $input; $input | ForEach-Object { Write-Host "seen:$_" } }; 1, 2 | f',
    'function f { [void]$input; $input | ForEach-Object { Write-Host "seen:$_" } }; 1, 2 | f',
    "$s = { try { zzqfoo =5 } catch { 'caught' }; Set-Alias -Scope Script zzqfoo Write-Output }; & $s; & $s",
    "function f { Set-Alias zzq Write-Output }; f; zzq 'leaked'",
    "Set-Alias zzq Write-Output; zzq 'resolved'",
    "Set-Alias zzq iex; zzq 'Write-Output loaded'",
    "Set-Alias -Na zzq -Val Write-Output; zzq 'abbreviated'",
    "Set-Alias zzq Write-Output; $n = 'zzq'; & $n 'dispatched'",
    "Set-Alias zzq *; (Get-Alias zzq).Definition; zzq 'nothing'",
    "Set-Alias zzq Write-Output; (Get-Alias zzq).Definition",
    "Set-Alias zzq Write-Output; $n = 'zzq'; (Get-Alias $n).Definition",
    "Set-Alias zzq Write-Output; (Get-Alias | Where-Object { $_.Name -eq 'zzq' }).Definition",
    "Set-Alias zzq Write-Output; (alias zzq).Definition",
    "Set-Alias zzq Write-Output; ${alias:zzq}",
    "Set-Alias zzq Write-Output; zzq 'exported'; Export-ModuleMember -Alias zzq",
    "Get-Command zzqnope -ErrorAction SilentlyContinue; Set-Alias zzq Write-Output; $?",
    "New-Alias zzq Write-Output; New-Alias zzq Write-Host; zzq 'first-wins'",
    "Set-Alias global:zzq Write-Output; (Get-Alias 'global:zzq').Definition; zzq 'unqualified'",
    "Set-Alias -Value Write-Output -Name zzq; zzq 'named-out-of-order'",
    "Set-Alias -N zzq -V Write-Output; zzq 'one-letter'",
    "Set-Alias -Description d zzq Write-Output; zzq 'described'",
    "function alias { 'from-function' }; Set-Alias zzq Write-Output; alias zzq",
    "function Get-Alias { 'from-function' }; Set-Alias zzq Write-Output; alias zzq",
    "Set-Alias -Force zzq Write-Output; zzq 'forced'",
    "Set-Alias zzq Write-Output -PassThru; zzq 'passthru'",
    "$env:zzq = '7'; (item env:zzq).Value",
    "$env:zzq = '7'; function item { Write-Output 'from-function' }; item env:zzq",
    "function member { Write-Output 'from-function' }; member",
    "function variable { Write-Output 'from-function' }; variable zzqnope",
    "function childitem { Write-Output 'from-function' }; childitem zzqnope",
    "function gerr { Write-Output 'from-function' }; gerr",
    "function fhx { Write-Output 'from-function' }; fhx",
    "function Set-Alias { Write-Output 'nope' }; Set-Alias zzq Write-Output; zzq 'x'",
    "Set-Alias zzq Write-Host; Set-Alias mk Set-Alias -Force; mk zzq Write-Output; zzq 'x'",
    "$n = 'zq2'; Set-Alias zq2 Write-Host; Set-Alias $n Write-Output; zq2 'y'",
    "Set-Alias zzq Write-Host; $c = 'Set-Alias'; & $c zzq Write-Output; zzq 'x'",
    "Set-Alias zzq Write-Output; Set-Item alias:zzq Write-Host; zzq 'hi'",
    "Set-Alias zzq Write-Output; Remove-Item alias:zzq; zzq 'hi'",
    "Set-Alias zq3 Write-Output; ${alias:zq3} = 'Write-Host'; zq3 'z'",
    "Set-Alias zzq Write-Output; Invoke-Expression 'Set-Alias zzq Write-Host'; zzq 'x'",
    "$h = @{ k = 'Set-Alias zzq Write-Host' }; Set-Alias zzq Write-Output; iex $h.k; zzq 'x'",
    "$s = 'abc'; [Array]::Reverse($s); Write-Output $s",
    "$x = 1, 2, 3; Write-Output $x[0]; [Array]::Reverse($x); Write-Output $x[0]",
    "$x = 1, 2, 3; $x[0] = 9; [Array]::Reverse($x); Write-Output $x",
    "$x = 1, 2, 3; Write-Output $x[0]; $x[0] = 9; Write-Output $x[0]",
    "$x = 1, 2, 3; $y = $x; Write-Output $y[0]; [Array]::Reverse($x); Write-Output $y[0]",
    "$x = 1, 2, 3; $c = '$x = 7, 8, 9'; iex $c; [Array]::Reverse($x); Write-Output $x",
    "function f { [Array]::Reverse($x) }; $x = 1, 2, 3; f; Write-Output $x",
    "$x = $(Write-Host 'a'; 1), $(Write-Host 'b'; 2); [Array]::Reverse($x); Write-Output $x",
    "$x = 1, 2, 3; $r = [Array]::Reverse($x); Write-Output $x",
    "$x = 1, 2, 3; [Array]::Clear($x, 0, 1); Write-Output $x",
    "$x = 1, 2, 3; $y = 0, 0, 0; [Array]::Copy($x, $y, 3); Write-Output $y",
    "$x = 1, 2, 3; [Array]::Reverse($x, 0, 2); Write-Output $x",
    "$x = 1, 2, 3; $x.SetValue(9, 0); Write-Output $x",
    "$x = 1, 2, 3; $y = 0, 0, 0; $x.CopyTo($y, 0); Write-Output $y",
    "$x = 1, 2, 3; $y = $x; $y[0] = 9; Write-Output $x[0]",
    "$x = 1, 2, 3; for ($i = 0; $i -lt 2; $i++) { Write-Output $x[0]; [Array]::Reverse($x) }",
    "$x = 1, 2, 3; [Array]::Reverse(($x)); Write-Output $x",
    "$p = @(@(1, 2), @(3, 4)); [Array]::Reverse($p[0]); Write-Output $p[0]",
    "$b = 1, 2, 3; [Array]::Reverse($b, 0, 99); Write-Output $b",
    "$x = 1, 2, 3; $script:x[0] = 9; Write-Output $x[0]",
    "$x = 1, 2, 3; [Array]::Reverse($script:x); Write-Output $x",
    "$x = 1, 2, 3; $y = $x; $x = 9, 9, 9; Write-Output $y",
    "[string]$q = 'abc'; Write-Output $q.Substring(1, 1)",
    '[int]$q = 5; Write-Output $q.ToString()',
    "$q, $r = 'abc', 'd'; Write-Output $q.SUBSTRING(1, 1); Write-Output $r",
    '[string]$q = 5; $q = 1, 2, 3; Write-Output $q.Length',
    '[string]$q = 5; $q = 1, 2, 3; Write-Output (,$q)',
    "[string]$q = 5; $q += 'a'; Write-Output (,$q)",
    "$q = [string]5; $q = 1, 2, 3; Write-Output (,$q)",
    "[string]$q = 5; $q = 1, 2, 3; Write-Output $q.GetType().FullName",
    "$q = 'abc'; [int]$q = 5; Write-Output $q.GetType().FullName",
    "[int]$q = 5; $q = 'abc'; Write-Output $q",
    "function Get-Zqfrob { Write-Output 'hit' }; Zqfrob",
    "Set-Alias Get-Zqal Write-Output; Zqal 'x'",
    "function Get-Zqfrob { Write-Output 'p' }; function Zqfrob { Write-Output 'b' }; Zqfrob",
    "function Get-Get-Zqfrob { Write-Output 'hit' }; Get-Zqfrob",
    "function Get-Zq-Frob { Write-Output 'hit' }; Zq-Frob",
    "$env:zzq = '7'; function Get-Item { Write-Output 'from-function' }; item env:zzq",
    "$x = 'a'; function f { Write-Host (variable x -ValueOnly) }; f; $x = 'c'",
    "$x = 'a'; function f { Write-Host (item variable:x).Value }; f; $x = 'c'",
    "$x = 'a'; function f { Write-Host (Get-Item variable:x).Value }; f; $x = 'c'",
    "$env:z = 'v'; Write-Output $env:z",
    '$x = 1, 2, 3; $y = $x; $y = 9, 9, 9; [Array]::Reverse($x); Write-Output $y',
    '$x = 1, 2, 3; $y = $x; $z = $y; [Array]::Reverse($z); Write-Output $x',
    "$s = 'abcd'; $t = $s; $t = 1, 2, 3; [Array]::Reverse($t); Write-Output $s.Length",
    '$x = 1, 2, 3; $y = [array]$x; $y[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; $y = $x -as [array]; $y[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; [int[]]$y = $x; $y[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; [Array]::Reverse([int[]]$x); Write-Output $x',
    '$x = 1, 2, 3; [Array]::Reverse($x -as [array]); Write-Output $x',
    "$x = 1, 2, 3; $h = @{}; $h['k'] = $x; $x[0] = 9; Write-Output $h['k'][0]",
    '$x = 1, 2, 3; $a = @($Null); $a[0] = $x; $x[0] = 9; Write-Output $a[0][0]',
    "$m = 'Reverse'; $x = 1, 2, 3; [Array]::$m($x); Write-Output $x[0]",
    '$s = [byte[]](1, 2, 3); $d = [byte[]](0, 0, 0); '
    '[Buffer]::BlockCopy($s, 0, $d, 0, 3); Write-Output $d',
    "[Convert]::ToBase64CharArray(1, 2, 3, 4); Write-Output 'after'",
    "[string]$q = 5; [System.String]$q = 'ab'; Write-Output $q",
    '$x = 1, 2, 3; $y = $($x); [Array]::Reverse($x); Write-Output $y',
    '$x = 1, 2, 3; $o.P = $x; $x[0] = 9; Write-Output $o.P[0]',
    '$x = 1, 2, 3; $l.Add($x); $x[0] = 9; Write-Output $l[0][0]',
    '$x = 1, 2, 3; $o = New-Object PSObject; $o.P = $x; $x[0] = 9; Write-Output $o.P[0]',
    '$x = 1, 2, 3; $l = New-Object Collections.ArrayList; [void]$l.Add($x); '
    '$x[0] = 9; Write-Output $l[0][0]',
    '$x = 1, 2, 3; $h = @{ k = $x }; $x[0] = 9; Write-Output $h[\'k\'][0]',
    '$x = 1, 2, 3; $a = 0, 0; $a[0] = $x; $x[0] = 9; Write-Output $a[0][0]',
    '$x = 1, 2, 3; $a, $b = $x, 9; $a[0] = 7; Write-Output $x[0]',
    '$x = 1, 2, 3; $y = $x; . { $y = 9, 9, 9 }; [Array]::Reverse($x); Write-Output $y',
    '$x = 1, 2, 3; $y = $x; & { $y = 9, 9, 9 }; [Array]::Reverse($x); Write-Output $y',
    '[string]$y = 0; $x = 1, 2, 3; $y = $x; [Array]::Reverse($x); Write-Output $y',
    "$x = 1, 2, 3; $h = @{}; $h['k'] = $x; [Array]::Reverse($h['k']); Write-Output $x",
    '$p = @(@(1, 2), @(3, 4)); foreach ($e in $p) { [Array]::Reverse($e) }; Write-Output $p[0]',
    '$x = 1, 2, 3; $y = if ($True) { $x }; $x[0] = 9; Write-Output $y[0]',
    'function f($a) { $script:k = $a }; $x = 1, 2, 3; f $x; $x[0] = 9; Write-Output $k[0]',
    '$x = 1, 2, 3; $y = $x; $x | Set-Variable z; $y[0] = 9; Write-Output $z',
    '$x = 1, 2, 3; Write-Output -NoEnumerate $x | Set-Variable z; $y = $x; $y[0] = 9; '
    'Write-Output $z',
    '$x = 1, 2, 3; $o = [pscustomobject]@{ P = 0 }; $o.P = $x; $x[0] = 9; Write-Output $o.P',
    "$x = 1, 2, 3; $h = @{}; $h['k'] = $x; Write-Output $h['k']",
    '$x = 1, 2, 3; $o = [pscustomobject]@{ P = 0 }; $o.P = $x; Write-Output $o.P',
    '$x = 1, 2, 3; $a = 0, 0; $a[0] = $x; Write-Output $a[0]',
    '$x = 1, 2, 3; $h = @{ k = $x }; Write-Output $h.k',
    '$x = 1, 2, 3; $a, $b = $x, 9; Write-Output $a',
    '$x = 1, 2, 3; $o = [pscustomobject]@{ P = 0 }; $o.P = $x; $o.P[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; $a = 0, 0; $a[0] = $x; $a[0][0] = 9; Write-Output $x',
    '$x = 1, 2, 3; $l = New-Object Collections.ArrayList; [void]$l.Add($x); $l[0][0] = 9; '
    'Write-Output $x',
    '$x = 1, 2, 3; $h = @{ k = $x }; $h.k[0] = 9; Write-Output $x',
    "$x = 1, 2, 3; $h = @{ k = $x }; $y = $h['k']; $y[0] = 9; Write-Output $x",
    '$p = @(@(1, 2), @(3, 4)); $q = $p[0]; $q[0] = 9; Write-Output $p[0][0]',
    '$p = @(@(1, 2), @(3, 4)); $p | ForEach-Object { [Array]::Reverse($_) }; Write-Output $p[0]',
    '$p = @(@(1, 2), @(3, 4)); for ($i = 0; $i -lt 1; $i++) { [Array]::Reverse($p[$i]) }; '
    'Write-Output $p[0]',
    'function f($a) { [Array]::Reverse($a) }; $x = 1, 2, 3; f $x; Write-Output $x',
    '$sb = { param($a) [Array]::Reverse($a) }; $x = 1, 2, 3; & $sb $x; Write-Output $x',
    '$x = 1, 2, 3; function f { , $script:x }; $y = f; $y[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; $a, $b = $x, 9; [Array]::Reverse($a); Write-Output $x',

    #: What the environment drive is asked to preserve the behaviour of. The drive converts what a
    #: store hands it to the text it holds, so each row stores a value whose text is one on every
    #: host and reads back the string the conversion left: a number, a boolean, a char, a string, a
    #: value read through a type constraint, an element of a loop. An array never settles, an empty
    #: string removes the name rather than holding one, and the last two rows carry the same
    #: constraint shapes in a script variable, where no drive converts what the store hands it.
    "$env:zq = 5; Write-Output ($env:zq + 1)",
    "$env:zq = $true; Write-Output ($env:zq + 1)",
    "$env:zq = [char]'a'; Write-Output ($env:zq + 1)",
    "$env:zq = 5; Write-Output $env:zq.GetType().Name",
    "$env:zq = 1, 2; Write-Output $env:zq",
    "$env:zq = 1, 2; Write-Output $env:zq.Count",
    "$env:zq = ''; Write-Output ($null -eq $env:zq)",
    "$env:zq = ''; Write-Output $env:zq.GetType().Name",
    "$env:zq = '5'; $env:zq -= 1; Write-Output ($env:zq + 1)",
    "$env:zq = 'a'; $env:zq *= 0; Write-Output ($null -eq $env:zq)",
    "[int]$env:zq = 5; Write-Output ($env:zq + 1)",
    "[string]$env:zq = ''; Write-Output ($null -eq $env:zq)",
    '$x = 1, 2, 3; $env:zq = $x; [Array]::Reverse($x); Write-Output $env:zq',
    'foreach ($env:zq in 1, 2) { Write-Output ($env:zq + 1) }',
    "$env:zq = 'x'; Remove-Item env:zq; Write-Output ($null -eq $env:zq)",
    "[string]$q = '5'; $q -= 1; Write-Output ($q + 1)",
    "[string]$q = ''; foreach ($q in 1, 2) { Write-Output ($q + 1) }",

    #: What the drive's hold on a type is asked to preserve the behaviour of. `Get-Member` lists the
    #: members of the string the drive holds and not of the value handed to it, whichever type that
    #: value was: an integer, an element a loop stores, a value under a cast, a string. The last row
    #: stores a Double, whose text depends on the host, so the store settles nowhere and the script
    #: stays as written.
    '$env:zq = 5; Write-Output ($env:zq | Get-Member)[3].Name',
    'foreach ($env:zq in 1, 2) { Write-Output ($env:zq | Get-Member)[3].Name }',
    '[int]$env:zq = 5; Write-Output ($env:zq | Get-Member)[3].Name',
    "$env:zq = 'a'; Write-Output ($env:zq | Get-Member)[3].Name",
    "foreach ($env:zq in 'a', 'b') { Write-Output ($env:zq | Get-Member)[3].Name }",
    '$env:zq = 5.5; Write-Output ($env:zq + 1)',

    #: What a write onto the drive is asked to preserve the behaviour of. A `Set-Content` onto a
    #: name is read as a write of it, so the read after it keeps the name: the stored value above
    #: does not answer, and neither does the default the engine gave the name before the script ran.
    #: `Remove-Item env:*` removes every name the drive holds and a .NET method writes a name no
    #: `$env:` occurrence spells, and both are writes all the same. The last rows read a stored name
    #: back through a .NET method, so the store is not one that nothing reads.
    "$env:zq = 'ab'; Set-Content env:zq 'cd'; Write-Output $env:zq",
    "Set-Content env:ComSpec 'cd'; Write-Output $env:ComSpec",
    "$env:zq = 'ab'; Remove-Item env:*; Write-Output ($env:zq + 1)",
    "[Environment]::SetEnvironmentVariable('ComSpec', 'x'); Write-Output $env:ComSpec",
    "$env:zq = 'v'; Write-Output ([Environment]::GetEnvironmentVariable('zq'))",
    "$env:ComSpec = 'x'; Write-Output ([Environment]::GetEnvironmentVariable('ComSpec'))",
    "$env:zq = 'v'; Write-Output ([Environment]::ExpandEnvironmentVariables('a%zq%b'))",

    #: What an array handed on without being put anywhere is asked to preserve the behaviour of.
    #: Each hands the array itself to a second name — a comma-return, a switch that writes it as one
    #: record, an array subexpression whose elements are arrays, a block's output — so a store
    #: through the second name is a store into what `$x` holds.
    '$x = 1, 2, 3; function f { , $x }; $y = f; $y[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; $y = Write-Output -NoEnumerate $x; $y[0] = 9; Write-Output $x[0]',
    '$x = @(@(1, 2), @(3, 4)); $y = @($x); $y[0][0] = 9; Write-Output $x[0][0]',
    '$x = 1, 2, 3; $y = & { , $x }; $y[0] = 9; Write-Output $x[0]',

    #: What a scope qualifier is asked to preserve the behaviour of. A qualifier names the scope a
    #: name is looked up in, so each row is answered in one scope and not in another: the hand-offs
    #: above spelled through `$script:`, a private variable read from a child scope, a name written
    #: through one scope and read through another, an engine default read from a scope the engine
    #: gave no copy of it and from one it did, a store read by a function defined before it, and
    #: `$local:` in a block that runs in its caller's scope.
    'function g($a) { [Array]::Reverse($a) }; $x = 1, 2, 3; g $script:x; Write-Output $x',
    '$sb = { param($a) [Array]::Reverse($a) }; $x = 1, 2, 3; & $sb $script:x; Write-Output $x',
    "$x = 1, 2, 3; $h = @{}; $h['k'] = $script:x; [Array]::Reverse($h['k']); Write-Output $x",
    '$x = 1, 2, 3; $l = New-Object Collections.ArrayList; [void]$l.Add($script:x); '
    '$l[0][0] = 9; Write-Output $x',
    '$x = 1, 2, 3; $o = [pscustomobject]@{ P = 0 }; $o.P = $script:x; $o.P[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; Write-Output -NoEnumerate $script:x | Set-Variable z; $z[0] = 9; '
    'Write-Output $x',
    "$private:x = 'a'; & { Write-Output $x }",
    "$private:x = 'a'; & { Write-Output $script:x }",
    "$private:x = 'a'; Write-Output $x",
    "$x = 'a'; Write-Output $global:x",
    "$global:x = 'b'; Write-Output $script:x",
    '& { Write-Output $local:ErrorActionPreference }',
    '& { Write-Output $local:ShellId }',
    'Write-Output $script:ShellId',
    "function f { Write-Host $script:x }; $x = 'a'; f; $x = 'b'; f",
    "function f { Write-Host $x }; $x = 'a'; f; $x = 'b'; f",
    "$x = 'a'; 1 | ForEach-Object { $local:x = 'b' }; Write-Output $x",
    "$x = 'a'; 1 | ForEach-Object { Write-Output $local:x }; $x = 'b'",
    "$x = 'a'; . { Write-Output $local:x }; $x = 'b'",
    "$x = 'a'; . { $local:x = 'b' }; Write-Output $x",

    #: What a store no statement of the script places is asked to preserve the behaviour of. A
    #: class property's initializer runs each time the class is constructed and not at the class
    #: statement, an array's `Set` and `Clear` and `PSVariable.Set` each write a variable no store
    #: spells, `Marshal.Copy` handed an array of objects fills a typed copy of it and leaves that
    #: array alone, code nobody can read may store through a container holding an array, and a body
    #: writing a Byte array writes Bytes.
    "class C { $P = [int]::TryParse('42', [ref]$script:x) }; $x = 0; $o = [C]::new(); "
    'Write-Output $x',
    "class C { $P = ($script:x = 5) }; $x = 0; $o = [C]::new(); Write-Output $x",
    '$x = 1, 2, 3; $x.Set(0, 9); Write-Output $x[0]',
    "$x = 'a'; $ExecutionContext.SessionState.PSVariable.Set('x', 'b'); Write-Output $x",
    '$b = 0, 0; $p = [Runtime.InteropServices.Marshal]::AllocHGlobal(2); '
    '[Runtime.InteropServices.Marshal]::WriteByte($p, 0, 7); '
    '[Runtime.InteropServices.Marshal]::Copy($p, $b, 0, 2); '
    '[Runtime.InteropServices.Marshal]::FreeHGlobal($p); Write-Output $b[0]',
    '$x = 1, 2, 3; $x.Clear(); Write-Output $x[0]',
    "$x = 1, 2, 3; $h = @{ k = $x }; $c = @('$h.k[0] = 9')[(Get-Random -Maximum 1)]; iex $c; "
    'Write-Output $x',
    'function dec($d) { $o = New-Object byte[] 2; $o[0] = $d; $o[1] = 1; $o }; '
    'Write-Output (dec 5)',

    #: What the hand-offs the rows above do not spell are asked to preserve the behaviour of. Each
    #: hands the array itself on through a place no occurrence of its name spells: an assignment
    #: used as a value, a member that is the object, a filtering cmdlet handed a block or the value
    #: itself, an information record, a parameter default, a hashtable key, a call filling a slot
    #: from its receiver or writing the slot it is handed, a collection of written objects, a class
    #: method's return, a class property's initial value, a null left operand, a read that reaches
    #: the caller's name, and an increment through an element. The last two rows order a read in an
    #: invoked block against the arguments the invocation evaluates before it runs the block.
    '$x = 1, 2, 3; $z = $y = $x; $z[0] = 9; Write-Output $x[0]',
    '$y = $x = 1, 2, 3; $y[0] = 9; Write-Output $x[0]',
    '$h = @{ k = ($x = 1, 2, 3) }; $h.k[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; $y = $x.SyncRoot; $y[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; $y = $x.psobject.BaseObject; $y[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; $y = Select-Object -InputObject $x; $y[0] = 9; Write-Output $x[0]',
    '$p = @(@(1, 2), @(3, 4)); $p | Where-Object { $_[0] = 9 }; Write-Output $p[0][0]',
    '$x = 1, 2, 3; $r = Write-Information $x 6>&1; $r.MessageData[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; & { param($a = $x) [Array]::Reverse($a) }; Write-Output $x',
    "$x = 1, 2, 3; $h = @{}; $h[$x] = 'v'; foreach ($k in @($h.Keys)) { $k[0] = 9 }; "
    'Write-Output $x[0]',
    '$x = @(@(1, 2), @(3, 4)); $y = 0, 0; $x.CopyTo($y, 0); $y[0][0] = 9; Write-Output $x[0][0]',
    '$x = 1, 2, 3; [Array]::Reverse($(,$x)); Write-Output $x',
    '$x = 1, 2, 3; foreach ($e in @(,$x)) { $e[0] = 9 }; Write-Output $x[0]',
    '$x = 1, 2, 3; $a, $b = Write-Output -NoEnumerate $x; $a[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; class C { static [object] M() { return $script:x } }; $y = [C]::M(); '
    '$y[0] = 9; Write-Output $x[0]',
    'class C { $P = $script:x }; $x = 1, 2, 3; $o = [C]::new(); $o.P[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; $a = $null; $a = $a + $x; $a[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; & { $y = $x; $y[0] = 9; $x = 5 }; Write-Output $x[0]',
    '$x = 1, 2, 3; 1 | ForEach-Object { $y = $x }; $y[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; $y = $x; $y[0]++; Write-Output $x[0]',
    '$x = 1, 2, 3; $h = @{ k = $x }; & { Write-Output $x[0] } ($h.k[0] = 9)',
    "$x = 'a'; & { Write-Output $x } ($x = 'b')",

    #: What a scope a read cannot see into is asked to preserve the behaviour of: a `trap` body runs
    #: in a scope of its own, and a variable a command makes private is as hidden from a child scope
    #: as one written `$private:`.
    "$x = 'a'; if ($true) { trap { Write-Output $local:x; continue }; throw 'e' }",
    "New-Variable -Name x -Option Private; $x = 'a'; & { Write-Output $x }",

    #: What a pass that reads names off the source is asked to preserve the behaviour of: a store
    #: read through a qualifier before it is overwritten, and a name a command assigns.
    '$x = Get-Random -Maximum 1; Write-Output $script:x; $x = 5; Write-Output $x',
    'New-Variable -Name q -Value 5; Write-Output ($q + 1)',

    #: What observes the removal of a statement or of a function definition. A junk remover argues
    #: that nothing sees what it drops, and each of these names one thing that does: the statements
    #: a fault would have skipped, the parameter binder, the automatic success variable, a read of
    #: the function table, a reader of the command table, the text a stored block renders as, and a
    #: second binding the name already had. Written in pairs wherever the same shape has a benign
    #: twin, so that a refusal covering both says nothing.
    "function K { $Null = [Int]'abc' }; K; Write-Host 'A'",
    "$Null = [Int]'abc'; Write-Host 'A'",
    "$Null = 1 / 0; Write-Host 'A'",
    "$Null = [Int]'42'; Write-Host 'A'",
    "function K { param([int] $x = 'abc') }; K; Write-Host 'A'",
    "function K { param([int] $x = '42') }; K; Write-Host 'A'",
    "function K { $Null = 1 }; Write-Error 'e'; K; Write-Host $?",
    'function K { $Null = 1 }; K; Write-Host ($function:K -ne $Null)',
    "function K { $Null = 1 }; K; $Null = (Get-Command K).Name; Write-Host 'A'",
    "$Null = (Get-Command K).Name; function K { $Null = 1 }; K; Write-Host 'A'",
    "function vnMTH { $Null = 1 }; vnMTH; $Null = (Get-Command *vnMT*).Name; Write-Host 'A'",
    'K; function K { $Null = 1 }; Write-Host $?',
    'function K { $Null = 1 }; K; $b = { K }; Write-Host $b',
    'function Measure-Object { $Null = 1 }; Measure-Object; 1, 2, 3 | measure',
    "function Get-Language { $Null = 668 }; language; Write-Host 'A'",
    "function q { $Null = 1 }; ${function:q} = { Write-Host 'P' }; q",
    "$n = 'q'; function K { $Null = 1 }; Set-Alias $n K; q; Write-Host 'A'",
    "function K { [Alias('q')] param() $Null = 1 }; q; Write-Host 'A'",
    "$env:B = 'function K { Write-Host P }'; Invoke-Expression $env:B; function K { 42 }; "
    "$x = K; Write-Output $x; $env:C = 'K'; Invoke-Expression $env:C",

    #: A member the Extended Type System re-points is not the member the collected metadata
    #: describes, which is the whole reason the closed-world model exists. Each of these mutates one
    #: and then reads it; the pair beneath them reads the same member with nothing mutated, so a
    #: refusal covering both says nothing.
    "Update-TypeData -TypeName System.String -MemberName Zq -MemberType ScriptProperty "
    "-Value { Write-Host 'S' }; $Null = 'abc'.Zq; Write-Host 'A'",
    "Update-TypeData -Force -TypeName System.String -MemberName Length -MemberType ScriptProperty "
    "-Value { 99 }; Write-Host 'abc'.Length",
    "$Null = 'abc'.Length; Write-Host 'A'",
    "Write-Host 'abc'.Length",

    #: What a raise abandons. A bareword carrying an assignment marker is the shape an obfuscator
    #: pads with, and 5.1 answers it with `CommandNotFoundException` — terminating at script scope,
    #: caught by an empty `catch` inside a `try`. Either way the statements it skips do not run, and
    #: a rewrite that drops the raise has to drop them with it.
    "try { zzq0000=5; 'tail' } catch {}; 'next'",
    "function f { try { zzq0000=5; 'tail' } catch {} }; Write-Host (f)",
    "function f { try { 'tail' } catch {} }; Write-Host (f)",
    "try { zzq0000=5 } catch {}; 'next'",
    "zzqfoo1; function zzqfoo1 { 'boom' }; zzqfoo1",
    "function zzqfoo1 { 'boom' }; zzqfoo1",

    #: What the empty `catch` around a noise bareword is claimed to swallow. A clause with a type
    #: filter that misses swallows nothing and 5.1 ends the run; a clause that matches leaves the
    #: error in `$Error` and `$?` all the same. Each is paired with the form the removal is entitled
    #: to, so a refusal covering both says nothing.
    "try { zzqq0 =5 } catch [System.IO.IOException] {}; Write-Host 'after'",
    "try { zzqq0 =5 } catch {}; Write-Host 'after'",
    "$Error.Clear(); try { zzqq0 =5 } catch {}; Write-Host $Error.Count",
    "$Error.Clear(); Write-Host $Error.Count",
    "try { zzqq0 =5 } catch {}; Write-Host $?",
    "try { item =5 } catch {}; Write-Host 'after'",
    "trap { continue }; zzq0000=5; Write-Host 'after'",
    "trap { Write-Host 'trapped'; continue }; zzq0000=5; Write-Host 'after'",
    "try { zzq0000=5 } finally { Write-Host 'fin' }; Write-Host 'after'",

    #: What a sub-expression that stores and loops is asked to preserve the behaviour of. The first
    #: two are bodies the sub-expression evaluator folds, so the differential holds the transcript
    #: the fold has to keep; each of the rest is a body it must refuse, and each names the one thing
    #: that makes the fold unsound — a name the enclosing scope wrote, a name the body writes that
    #: a later statement observes, the state a second evaluation of one site would carry, the
    #: `$null` 5.1 keeps where the interpreter's stream drops it, and a write no occurrence in the
    #: tree names.
    "Write-Output $($r = ''; foreach ($e in 'a', 'b') { $r = $r + $e }; $r)",
    'Write-Output $(foreach ($e in \'a\', \'b\') { $e })',
    "$q = 'a'; Write-Output $($q + 'b')",
    'Write-Output $($w = \'x\'; $w); Write-Output $w',
    "Set-Variable s 'A'; Write-Output $($s + 'B')",
    "foreach ($i in 1..2) { Write-Output $($c = $c + 'x'; $c) }",
    'foreach ($i in 1..2) { Write-Output $(if (0) { $m = \'A\' }; $o = "${m}"; '
    "$m = 'B'; $o) }",
    "Write-Output @($('a'; $z; 'b')).Count",
    'iex \'$u = "U"\'; Write-Output $($u + \'x\')',
    "Set-Variable q 5; function fq { $q + 1 }; Write-Output (fq)",

    #: What a fold's value spelling is asked to preserve the behaviour of. A `Char` and a `Byte`
    #: are the two widths the language spells no literal of, so each row reads the type back after
    #: the fold has spelled the value the body computed; a fold that wrote the wider value the
    #: payload alone names would answer the read the other way.
    '$x = $($r = [char]66; $r); Write-Output ($x -is [char])',
    '$x = $($r = [byte]77; $r); Write-Output ($x -is [byte])',

    #: What retention is asked to preserve the behaviour of. The read is spelled, so the retained
    #: store is owed in both models; the read inside the payload is not, so the row is the one the
    #: trusting model's contract costs — the defect it opens is recorded beside the differential.
    "$x = $($w = 'a'; 'v'); Write-Output $w",
    "$c = 'Write-Output $w'; $x = $($w = 'a'; 'v'); iex $c",

    #: What an abbreviated parameter is asked to preserve the behaviour of. Each binding was
    #: measured on 5.1: the alias and any unambiguous prefix name the parameter the written-out
    #: spelling does, a cmdlet's own parameters winning over the common ones where a prefix matches
    #: both, and a prefix that names two parameters or a common parameter the cmdlet does not carry
    #: binding nothing at all. Spelling one out therefore changes nothing the script does, and the
    #: two that bind nothing are left as written.
    "Set-Alias q1 -V Write-Output; q1 'x'",
    "Set-Alias q2 -v Write-Output; q2 'y'",
    "$o = [pscustomobject]@{}; Add-Member -Type NoteProperty k v -InputObject $o; $o.k",
    "$o = [pscustomobject]@{}; Add-Member -ty NoteProperty k v -InputObject $o; $o.k",
    "Get-Date -c; Write-Output 'ran'",
    "Write-Output (Get-Date -Y 2020 -Month 1 -Day 1).Year",

    #: What a variable written through the object that holds it is asked to preserve the behaviour
    #: of. `Get-Variable` without `-ValueOnly`, `Get-ChildItem variable:` and the session state's
    #: `PSVariable.Get` hand out the variable itself, and a store into its `Value` rebinds the name
    #: wherever the object has gone; the session state's `PSVariable` also reads and removes a
    #: variable by name.
    "$b = 'a'; $v = Get-Variable b; $v.Value = 'b'; Write-Output $b",
    "$b = 'a'; (Get-Variable b).set_Value('b'); Write-Output $b",
    "$b = 'a'; $ExecutionContext.SessionState.PSVariable.Get('b').Value = 'b'; Write-Output $b",
    "function g { (Get-Variable b -Scope 1).Value = 'b' }; $b = 'a'; g; Write-Output $b",
    "$b = 'a'; $v = Get-ChildItem variable:b; $v.Value = 'b'; Write-Output $b",
    "$b = 'a'; Get-Variable b | ForEach-Object { $_.Value = 'b' }; Write-Output $b",
    "$b = 'a'; $v = Get-Variable; ($v | Where-Object Name -eq 'b').Value = 'b'; Write-Output $b",
    "$x = 'a'; Write-Output $ExecutionContext.SessionState.PSVariable.GetValue('x')",
    "$b = 'a'; $p = $ExecutionContext.SessionState.PSVariable; $p.Set('b', 'b'); Write-Output $b",
    "$b = 'a'; $ExecutionContext.SessionState.PSVariable.Remove('b'); Write-Output $b",

    #: What an expression that gives back the very array it is handed is asked to preserve the
    #: behaviour of: a multi-assignment slot holds the element opposite it and not the whole value,
    #: `@( )` around a cast to an array type or around a typed local returns that array unwrapped,
    #: and `*` by a count of one returns its left operand.
    '$x = 1, 2, 3; $b, $c = $x; [Array]::Reverse($x); Write-Output $b',
    '$x = 1, 2, 3; $b, $c = $x, 5; $b[0] = 9; Write-Output $x',
    "$h = @{}; $a, $h['k'] = 1, 2; Write-Output $a; Write-Output $h['k']",
    '$v = New-Variable q 1 -PassThru; $v.Value = 5; Write-Output $q',
    "$b = 'a'; (Get-Variable b).Value = 'b'; Write-Output $b",
    "$b = 'a'; $v = Get-Variable b -ValueOnly; $v = 'x'; Write-Output $b",
    "$x = 'a'; Remove-Variable x*; Write-Output $x",
    "$x = 'a'; Write-Host $x; $c = @('Write-Host $x')[(Get-Random -Maximum 1)]; iex $c",
    "$x = $($y = 'a'; 'v'); Write-Output $x; "
    "Write-Output ((Get-Variable | Where-Object Name -eq 'y').Value)",
    "$x = 1, 2, 3; $c = @('$x[0] = 9')[(Get-Random -Maximum 1)]; "
    'function f { iex $c }; f; Write-Output $x',
    "$x = 1, 2, 3; $c = @('$x[0] = 9')[(Get-Random -Maximum 1)]; "
    '& ([scriptblock]::Create($c)); Write-Output $x',
    '$x = 1, 2, 3; $y = @([object[]]$x); $y[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; [Array]::Reverse(@([object[]]$x)); Write-Output $x',
    'function f { [object[]]$a = 1, 2; [Array]::Reverse(@($a)); Write-Output $a }; f',
    '$y = 1, 2; $z = $y * 1; $z[0] = 9; Write-Output $y',
    '$x = 1, 2, 3; [Array]::Reverse($x * 1); Write-Output $x',
    '$x = @(Get-Random -Maximum 1), 2, 3; [Array]::Reverse($x * 1); Write-Output $x',

    #: What code nobody can read, run somewhere other than the statement that holds the array, is
    #: asked to preserve the behaviour of: in a called function, in a block `&` or `Invoke-Command`
    #: runs, and through `InvokeScript`. Each payload is picked by an index no reading of the source
    #: settles. Such code reaches every array a container or a second name holds, sets a `$script:`
    #: variable, and may define a function under a command's name that a later call then runs.
    "$x = 1, 2, 3; $h = @{ k = $x }; $c = @('$h.k[0] = 9')[(Get-Random -Maximum 1)]; "
    'function f { iex $c }; f; Write-Output $x',
    "$x = 1, 2, 3; $y = $x; $c = @('$y[0] = 9')[(Get-Random -Maximum 1)]; "
    'function f { iex $c }; f; Write-Output $x',
    "$x = 1, 2, 3; $y = & { ,$x }; $c = @('$y[0] = 9')[(Get-Random -Maximum 1)]; "
    'function f { iex $c }; f; Write-Output $x',
    "$x = 1, 2, 3; $y = & { ,$x }; $c = @('$y[0] = 9')[(Get-Random -Maximum 1)]; iex $c; "
    'Write-Output $x',
    "$x = 1, 2, 3; $h = @{ k = $x }; $c = @('$h.k[0] = 9')[(Get-Random -Maximum 1)]; "
    '$s = [scriptblock]::Create($c); & $s; Write-Output $x',
    "$x = 1, 2, 3; $h = @{ k = $x }; $c = @('$h.k[0] = 9')[(Get-Random -Maximum 1)]; "
    '$ExecutionContext.InvokeCommand.InvokeScript($c) | Out-Null; Write-Output $x',
    "$x = 1, 2, 3; $h = @{ k = $x }; $c = @('$h.k[0] = 9')[(Get-Random -Maximum 1)]; "
    '$s = [scriptblock]::Create($c); Invoke-Command -ScriptBlock $s; Write-Output $x',
    "$x = 1, 2, 3; $h = @{ k = $x }; function f { & ([scriptblock]::Create($c)) }; "
    "$c = @('$h.k[0] = 9')[(Get-Random -Maximum 1)]; f; Write-Output $x",
    "$x = 'a'; function f { iex $c }; $c = @('$script:x = 5')[(Get-Random -Maximum 1)]; f; "
    'Write-Output $x',
    "$x = 'a'; $c = @('$script:x = 5')[(Get-Random -Maximum 1)]; & ([scriptblock]::Create($c)); "
    'Write-Output $x',
    "$x = 1, 2, 3; $c = @('$x[1] = 9')[(Get-Random -Maximum 1)]; "
    'function f { iex $c }; f; Write-Output $x[1]',
    "$x = 'a'; $c = @('function Write-Host { $script:x = 5 }')[(Get-Random -Maximum 1)]; iex $c; "
    "$x = 'b'; Write-Host 'hi'; Write-Output $x",
    "$c = @('function Write-Host { $h.k[0] = 9 }')[(Get-Random -Maximum 1)]; iex $c; "
    "$x = 1, 2, 3; $h = @{ k = $x }; Write-Host 'hi'; Write-Output $x",

    #: What an object that keeps the array it is handed is asked to preserve the behaviour of: a
    #: note property, a property bag, a list, a list adapter, the application domain's data, and a
    #: sorted copy that is the array itself. Code nobody can read may store through each, and so
    #: may a method of the keeper that the script calls itself.
    "$o = New-Object PSObject; $x = 1, 2, 3; $o | Add-Member -NotePropertyName k "
    "-NotePropertyValue $x; $c = @('$o.k[0] = 9')[(Get-Random -Maximum 1)]; iex $c; "
    'Write-Output $x',
    "$o = New-Object PSObject; $x = 1, 2, 3; Add-Member -InputObject $o -NotePropertyName k "
    "-NotePropertyValue $x; $c = @('$o.k[0] = 9')[(Get-Random -Maximum 1)]; iex $c; "
    'Write-Output $x',
    "$x = 1, 2, 3; $o = New-Object PSObject -Property @{ k = $x }; "
    "$c = @('$o.k[0] = 9')[(Get-Random -Maximum 1)]; iex $c; Write-Output $x",
    "$x = 1, 2, 3; $l = New-Object Collections.ArrayList; "
    ",$l | ForEach-Object -MemberName Add -ArgumentList (,$x) | Out-Null; "
    "$c = @('$l[0][0] = 9')[(Get-Random -Maximum 1)]; iex $c; Write-Output $x",
    "$x = 1, 2, 3; $l = New-Object Collections.ArrayList; [void]$l.Add($x); "
    "$c = @('$l[0][0] = 9')[(Get-Random -Maximum 1)]; iex $c; Write-Output $x",
    "$x = 1, 2, 3; $w = [Collections.ArrayList]::Adapter($x); "
    "$c = @('$w[0] = 9')[(Get-Random -Maximum 1)]; iex $c; Write-Output $x",
    "$x = 1, 2, 3; [AppDomain]::CurrentDomain.SetData('k', $x); "
    "$c = @('[AppDomain]::CurrentDomain.GetData(''k'')[0] = 9')[(Get-Random -Maximum 1)]; iex $c; "
    'Write-Output $x',
    "$x = 1, 2, 3; $y = Sort-Object -InputObject $x; $c = @('$y[0] = 9')[(Get-Random -Maximum 1)]; "
    'iex $c; Write-Output $x',
    '$x = 1, 2, 3; $w = [Collections.ArrayList]::Adapter($x); $w.Reverse(); Write-Output $x',

    #: What a store into the array a name holds is asked to preserve the behaviour of, where the
    #: array came to the name some other way than a plain assignment: a multi-assignment slot, a
    #: caller's variable a function body reads, a chained assignment, a `[ref]`, a rebinding in a
    #: dot-sourced block or on one arm of a branch. The last row stores two steps into a table, and
    #: the row before it is the caller's variable a function body reads in place of the script's.
    '$x = 1, 2, 3; $a, $b = 0, $x; $b[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; $a, $b = 0, $x, 5; $b[0][0] = 9; Write-Output $x',
    '$x = 1, 2, 3; function f { $o[0] = 9 }; function g($p) { $o = $p; f }; $o = 0, 0; g $x; '
    'Write-Output $x',
    '$x = 1, 2, 3; function f { if ((Get-Random -Maximum 1) -eq 1) { $o = 0, 0 }; $o[0] = 9 }; '
    'function g($p) { $o = $p; f }; g $x; Write-Output $x',
    '$x = 1, 2, 3; $a = $b = $x; $a[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; function f([ref]$r) { $r.Value[0] = 9 }; f ([ref]$x); Write-Output $x',
    '$x = 1, 2, 3; $y = 0, 0; . { $y = $x }; $y[0] = 9; Write-Output $x',
    '$x = 1, 2, 3; $y = 0, 0; if ((Get-Random -Maximum 1) -eq 0) { $y = $x }; $y[0] = 9; '
    'Write-Output $x',
    "function f { $script:o = 'a'; Write-Output $o }; function g { $o = 'b'; f }; g",
    '$x = 1, 2, 3; $h = @{ k = @{ j = $x } }; $h.k.j[0] = 9; Write-Output $x',

    #: What a store the object layer places against the objects its name may hold is asked to
    #: preserve the behaviour of: a name rebound in the statement of the store, an assignment a
    #: call writes through, a member the source does not name, a body run once per object, a
    #: reference kept in a variable, the pipeline variable of a `switch`, and a chained assignment.
    '$x = 1, 2, 3; $b = 7, 8; $null = (. { $b = $x }), ($b[0] = 9); Write-Output $x',
    '[Array]::Reverse(($x = 1, 2, 3)); Write-Output $x',
    "$x = 1, 2, 3; $h = @{ k = $x }; $n = @('k')[(Get-Random -Maximum 1)]; $h.$n[0] = 9; "
    'Write-Output $x',
    '$x = 1, 2, 3; $h = @{ SyncRoot = $x }; $h.SyncRoot[0] = 9; Write-Output $x',
    '$all = @(); 1..2 | ForEach-Object { if ($h) { $h.k[0] = 9 }; $x = 1, 2, 3; '
    '$h = @{ k = $x }; $all += ,$x }; Write-Output $all[0]',
    "$y = 'x'; $r = [ref]$y; $y = 'a'; $r.Value = 'b'; Write-Output $y",
    '$_ = 0, 0; $x = 1, 2, 3; switch (,$x) { default { $_[0] = 9 } }; Write-Output $x',
    '$x = 1, 2, 3; $w = ($z = $y = $x)[0]; $z[0] = 9; Write-Output $x',

    #: Each spelling of a name addressed as a string that hands the variable out or lists every
    #: variable is asked to preserve the behaviour of the one the census measured.
    "$x = 'a'; $v = Get-Item variable:\\x; $v.Value = 'b'; Write-Output $x",
    "$x = 'a'; $v = Get-Variable x -ValueOnly:$false; $v.Value = 'b'; Write-Output $x",
    "$x = 'a'; $global:ExecutionContext.SessionState.PSVariable.Set('x', 'b'); Write-Output $x",
    "$x = 'a'; $v = Get-ChildItem variable:\\; ($v | Where-Object Name -eq 'x').Value = 'b'; "
    'Write-Output $x',
    "$b = 'a'; $a, $ExecutionContext.SessionState.PSVariable.Get('b').Value = 1, 2; "
    'Write-Output $b',
    "$b = 'a'; Write-Output $ExecutionContext.SessionState.PSVariable.GetValue('b'); $b = 'c'; "
    'Write-Output $b',
    "$x = 'a'; $n = @('x')[(Get-Random -Maximum 1)]; $v = Get-Item \"variable:$n\"; "
    "$v.Value = 'b'; Write-Output $x",
    "$x = 'a'; $n = @('x')[(Get-Random -Maximum 1)]; Write-Output (Get-Item \"variable:$n\").Value",

    #: What a variable another scope's command removes, copies over or renames is asked to preserve
    #: the behaviour of: the session state's `PSVariable.Remove` and `Remove-Item variable:` remove
    #: the nearest variable of that name up the scope chain, `Copy-Item` and `Rename-Item` on the
    #: `Variable:` drive read one variable by name and write another, and `Get-Variable` run in a
    #: function hands out the caller's variable. `-OutVariable` keeps what `Get-Variable` wrote.
    "$x = 'a'; function f { $ExecutionContext.SessionState.PSVariable.Remove('x') }; f; "
    'Write-Output $x',
    "$x = 'a'; & { $ExecutionContext.SessionState.PSVariable.Remove('x') }; Write-Output $x",
    "$x = 'a'; function f { Remove-Item variable:x }; f; Write-Output $x",
    "$y = 'b'; $x = 'a'; Copy-Item variable:y variable:x; Write-Output $x",
    "$y = 'b'; $x = 'a'; Remove-Variable x; Rename-Item variable:y x; Write-Output $x",
    '$c = 1; function f { (Get-Variable c).Value++ }; f; Write-Output $c',
    "$x = 'a'; Write-Output (Get-Variable x -OutVariable v).Value; Write-Output $v.Name",

    #: What an error preference set by name is asked to preserve the behaviour of: `Stop` set
    #: through the session state or through a variable handed out makes a failed conversion
    #: terminate the script unless a `trap` handles it. The conversion is an argument, so that it
    #: stays where a bare one nothing notices is removed. What a caught error cuts short is asked the
    #: same of a store: the store before the failure is the one the read below the `try` observes.
    "$ExecutionContext.SessionState.PSVariable.Set('ErrorActionPreference', 'Stop'); "
    "trap { continue }; Write-Output ([int]'a'); Write-Output 'after'",
    "$v = Get-Variable ErrorActionPreference; $v.Value = 'Stop'; trap { continue }; "
    "Write-Output ([int]'a'); Write-Output 'after'",
    "$y = 'w'; try { $y = 'x'; [int]'a'; $y = 'v' } catch {}; Write-Output $y",

    #: What a store into an array made by no occurrence of its name is asked to preserve the
    #: behaviour of: code nobody can read run in a child scope, a method invoked by name through
    #: `ForEach`, a property read through its getter, an adapter's setter, and a store the right
    #: operand of `-join` makes after its left operand was evaluated.
    "$x = 1, 2, 3; $c = @('$x[1] = 9')[(Get-Random -Maximum 1)]; & { iex $c }; Write-Output $x[1]",
    "$x = 1, 2, 3; $c = @('$x[1] = 9')[(Get-Random -Maximum 1)]; "
    '$ExecutionContext.InvokeCommand.InvokeScript($c) | Out-Null; Write-Output $x[1]',
    "$x = 1, 2, 3; (,$x).ForEach('SetValue', 9, 0); Write-Output $x[0]",
    '$x = 1, 2, 3; ,$x | ForEach-Object SetValue 9 0; Write-Output $x[0]',
    '$x = 1, 2, 3; $x.get_SyncRoot()[0] = 9; Write-Output $x[0]',
    '$x = 1, 2, 3; [Collections.ArrayList]::Adapter($x).set_Item(0, 9); Write-Output $x[0]',
    "$x = 1, 2, 3; $h = @{ k = $x }; Write-Output ($x -join (& { $h.k[0] = 9; ',' }))",

    #: What a body reading a name its caller binds is asked to preserve the behaviour of: a called
    #: function reads the variable of the block that calls it, and a `switch` clause reads the value
    #: it runs for as `$_`, not what the script stored there.
    "function f { $x }; & { $x = 'a'; f }",
    '$_ = 5; switch (1) { default { Write-Output $_ } }',
    '$_ = 5; switch (1) { default {} }; Write-Output $_',
    '$_ = 5; switch (1) { default { $_ = 9 } }; Write-Output $_',

    #: What compares the identity of an array is asked to preserve the behaviour of: nothing stores
    #: into the array, and a copy put in place of one read is still told apart from the array the
    #: other read names, by the same read twice, a sorted copy, the application domain's data, `*`
    #: by a count of one, `@( )` around a cast, a multi-assignment slot and `+=` onto `$null`.
    '$x = 1, 2; Write-Output ([object]::ReferenceEquals($x, $x))',
    '$x = 1, 2; $y = Sort-Object -InputObject $x; Write-Output ([object]::ReferenceEquals($x, $y))',
    "$x = 1, 2; [AppDomain]::CurrentDomain.SetData('k', $x); "
    "Write-Output ([object]::ReferenceEquals($x, [AppDomain]::CurrentDomain.GetData('k')))",
    '$y = 1, 2; $z = $y * 1; Write-Output ([object]::ReferenceEquals($y, $z))',
    '$y = 1, 2; $n = 1; $z = $y * $n; Write-Output ([object]::ReferenceEquals($y, $z))',
    '$y = 1, 2; $z = $y * 1.4; Write-Output ([object]::ReferenceEquals($y, $z))',
    '$x = 1, 2, 3; $b = @(([object[]]$x)); Write-Output ([object]::ReferenceEquals($x, $b))',
    '$x = 1, 2, 3; $a, $b = ,$x; Write-Output ([object]::ReferenceEquals($x, $a))',
    '$x = 1, 2, 3; $b = $null; $b += $x; Write-Output ([object]::ReferenceEquals($x, $b))',
    "trap { continue }; if ($true) { trap [System.IO.IOException] { continue }; [int]'a'; Write-Host 'tail' }; "
    "Write-Host 'after'",
    "if ($true) { trap [System.IO.IOException] { continue }; [int]'a'; Write-Host 'tail' }; Write-Host 'after'",
    "trap { continue }; trap { Write-Host 'p' }; $u = [int]'a'; Write-Host 'after'",
    "try { trap { continue }; [int]'a'; Write-Host 'tail' } catch { }; Write-Host 'after'",
    "try { [int]'a'; Write-Host 'tail' } catch { }; Write-Host 'after'",
    "trap { continue }; if ($true) { trap { break }; if ($true) { trap { continue }; [int]'a'; Write-Host 'tail' }; "
    "Write-Host 'mid' }; Write-Host 'after'",
    "trap { continue }; if ($true) { trap { break }; if ($true) { [int]'a'; Write-Host 'tail' }; Write-Host 'mid' }; "
    "Write-Host 'after'",
    "$ErrorActionPreference = 'Stop'; trap { }; $null = [int]'a'; Write-Host 'after'",
    "$ErrorActionPreference = 'Stop'; trap { }; Write-Host 'after'",
    "trap { continue }; if ($true) { trap { continue }; [int]'a'; Write-Host 'tail' }; Write-Host 'after'",
    "trap { continue }; if ($true) { [int]'a'; Write-Host 'tail' }; Write-Host 'after'",
    "trap { continue }; foreach ($q in 1, 2) { trap { continue }; [int]'a'; Write-Host \"tail $q\" }; "
    "Write-Host 'after'",
    "trap { continue }; foreach ($q in 1, 2) { [int]'a'; Write-Host \"tail $q\" }; Write-Host 'after'",
    "$ErrorActionPreference = 'Stop'; trap { }; trap { continue }; [int]'a'; Write-Host 'after'",
    "$ErrorActionPreference = 'Stop'; trap { continue }; [int]'a'; Write-Host 'after'",
    "$ErrorActionPreference = 'Stop'; trap { }; [int]'a'; Write-Host 'after'",
    "trap { break }; trap { Write-Host 'x'; continue }; [int]'a'; Write-Host 'after'",
    "trap { continue }; trap { Write-Host 'p' }; [int]'a'; Write-Host 'after'",
    "trap { break }; trap { continue }; [int]'a'; Write-Host 'after'",
    "trap { continue }; trap { break }; [int]'a'; Write-Host 'after'",
    "trap { Write-Host 'first'; continue }; trap { Write-Host 'second'; continue }; [int]'a'; Write-Host 'after'",
    'trap { continue }; trap [System.Management.Automation.RuntimeException] { break }; $z = 0; 1/$z; '
    "Write-Host 'after'",
    "trap { continue }; $s = [string][char]256 + 'b'; $k = [char[]]$s | ForEach-Object { [byte][char]$_ }; "
    "Write-Host \"count=$($k.Count) key=$($k -join ',')\"",
    "$s = [string][char]256 + 'b'; $k = [char[]]$s | ForEach-Object { [byte][char]$_ }; "
    "Write-Host \"count=$($k.Count) key=$($k -join ',')\"",
    "trap { continue }; $a = @('x', '5'); for ($i = 0; $i -lt 2; $i++) { $y = [int]$a[$i] }; Write-Host \"y=$y\"",
    "$a = @('x', '5'); for ($i = 0; $i -lt 2; $i++) { $y = [int]$a[$i] }; Write-Host \"y=$y\"",
    'trap { continue }; $out = New-Object byte[] 3; '
    "for ($i = 0; $i -lt 3; $i++) { $out[$i] = 7 -bxor $k[$i % $k.Length] }; Write-Host \"out=$($out -join ',')\"",
    '$out = New-Object byte[] 3; for ($i = 0; $i -lt 3; $i++) { $out[$i] = 7 -bxor $k[$i % $k.Length] }; '
    "Write-Host \"out=$($out -join ',')\"",
    "trap { continue }; if ((Get-Date).Year -gt 2000) { trap [System.IO.IOException] { continue }; $v = [int]'a' }; "
    "Write-Host 'after'",
    "trap { continue }; foreach ($q in (Get-Date).Year) { trap [System.IO.IOException] { continue }; $v = [int]'a' }; "
    "Write-Host 'after'",
    "trap { continue }; if ((Get-Date).Year -gt 2000) { foreach ($q in 1, 2) { [int]'a'; Write-Host \"t $q\" }; "
    "trap { break } }; Write-Host 'after'",
    "trap { continue }; if ((Get-Date).Year -gt 2000) { $v = [int]'a'; Write-Host 't' }; Write-Host 'after'",
    "trap { continue }; try { $v = [int]'a'; trap { break } } finally { }; Write-Host 'after'",
    "trap { continue }; try { trap [System.IO.IOException] { continue }; $v = [int]'a' } finally { }; "
    "Write-Host 'after'",
    "try { trap { continue }; [int]'a'; try { throw 'x' } catch { Write-Host 'caught' } } catch { }; "
    "Write-Host 'after'",
    "& { foreach ($i in 1..2) { try { throw 'x' } catch { Write-Host 'a'; $null = [int]'b'; trap { break } }; "
    'trap { continue } } }',
    "foreach ($i in 1, 2) { try { trap { continue }; [int]'a'; break } catch { }; Write-Host \"after $i\" }",
    "try { $null = [int]'a'; Write-Host 'rest' } finally { }; Write-Host 'after'",
    "try { throw 'x' } catch { $null = [int]'a'; Write-Host 'c-rest' }; Write-Host 'after'",
    "try { trap { continue }; $v = [int]'a'; Write-Host \"rest $v\" } finally { }; Write-Host 'after'",
    "trap [System.Management.Automation.PSInvalidCastException] { break }; trap { }; [int]'a'; Write-Host 'after'; "
    "$ErrorActionPreference = 'Stop'",
    "trap { continue }; if ($true) { trap [System.IO.IOException] { continue }; if ($true) { trap { continue }; "
    "[int]'a' }; Write-Host 'mid' }; Write-Host 'after'",
    "$ErrorActionPreference = 'Stop'; trap [System.IO.IOException] { continue }; trap [Exception] { continue }; "
    "[int]'a'; Write-Host 'after'",
    "Set-StrictMode -Version 1; $w = 'a'; $m = 'out'; trap { continue }; "
    "if ($Host) { $w = $undefined; $m = 'in' }; Write-Host \"$m $w\"",
    "function f { trap { continue }; $v = [int]'a'; Write-Host \"rest $v\" }; try { f } catch { }; Write-Host 'after'",
    "try { $x = 'one'; $null = [int]'a'; $x = 'two' } finally { }; Write-Host $x",
    "try { throw 'x' } catch { $x = 'two'; $null = [int]'a'; $x = 'three' }; Write-Host $x",
    "trap { continue }; if ($Host) { $x = 'one'; $null = [int]'a'; $x = 'two' }; Write-Host $x",
    "$x = 'one'; try { $x = 'two'; $null = [int]'a'; $x = 'three' } catch [System.IO.IOException] { }; Write-Host $x",
    "$ErrorActionPreference = 'Ignore'; throw 'boom'; Write-Host 'after'",
    "$ErrorActionPreference = 'SilentlyContinue'; throw 'boom'; Write-Host 'after'",
    "$ErrorActionPreference = 0; throw 'boom'; Write-Host 'after'",
    '$ErrorActionPreference = \'SilentlyContinue\'; foreach ($i in 1, 2) { throw \'boom\'; Write-Host "in $i" }; Write-Host \'after\'',
    "function f { [CmdletBinding()] param(); throw 'x'; Write-Host 'f-after' }; f -ErrorAction SilentlyContinue; Write-Host 'after'",
    "function f { try { $null = [int]'a'; Write-Host 'f-rest' } finally { }; Write-Host 'f-after' }; f; Write-Host 'after'",
    'foreach ($i in 1, 2) { try { $null = [int]\'a\'; Write-Host "rest $i" } finally { }; Write-Host "next $i" }; Write-Host \'after\'',
    "try { try { $null = [int]'a'; Write-Host 'inner-rest' } finally { Write-Host 'f1' }; Write-Host 'outer-rest' } finally { Write-Host 'f2' }; Write-Host 'after'",
    "if ($Host) { try { $null = [int]'a'; Write-Host 'rest' } finally { }; Write-Host 'if-rest' }; Write-Host 'after'",
    "$x = 'one'; try { throw 'q' } catch { $x = 'two'; if ([int]'a') { }; $x = 'three' }; Write-Host $x",
    "try { throw 'x' } catch { foreach ($i in [int]'a') { }; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { switch ([int]'a') { 1 { } }; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { while ([int]'a') { }; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { if ($false) { } elseif ([int]'a') { }; Write-Host 'rest' }; Write-Host 'after'",
    "try { $x = 'one'; if ([int]'a') { }; $x = 'two' } finally { }; Write-Host $x",
    "try { throw 'x' } catch { for (; [int]'a'; ) { }; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { do { } while ([int]'a'); Write-Host 'rest' }; Write-Host 'after'",
    "$x = 'one'; try { $x = 'two'; $y = @([int]'a'); $x = 'three' } catch [System.IO.IOException] { }; Write-Host $x",
    "try { throw 'x' } catch { $y = @([int]'a'); Write-Host 'rest' }; Write-Host 'after'",
    "Invoke-Expression '$ErrorActionPreference = 0'; if ($Host) { throw 'vm'; exit }; Write-Host 'payload'",
    "Set-Variable -Name ('Error' + 'ActionPreference') -Value 0; throw 'boom'; Write-Host 'after'",
    "$ExecutionContext.SessionState.PSVariable.Set('ErrorActionPreference', 'SilentlyContinue'); throw 'boom'; Write-Host 'after'",
    "$t = @{ Name = 'ErrorActionPreference'; Value = 0 }; Set-Variable @t; throw 'boom'; Write-Host 'after'",
    "Set-Item -LiteralPath Variable:ErrorActionPreference 0; throw 'boom'; Write-Host 'after'",
    "foreach ($ErrorActionPreference in 'SilentlyContinue') { throw 'boom'; Write-Host 'in' }; Write-Host 'after'",
    "& { param($ErrorActionPreference) throw 'boom'; Write-Host 'in' } SilentlyContinue; Write-Host 'after'",
    "function g { throw 'x'; Write-Host 'g-after' }; function f { [CmdletBinding()] param() g; Write-Host 'f-after' }; f -ErrorAction SilentlyContinue; Write-Host 'after'",
    "function f { [CmdletBinding()] param() & { throw 'x'; Write-Host 'sb-after' }; Write-Host 'f-after' }; f -ErrorAction SilentlyContinue; Write-Host 'after'",
    '$null = Get-Random -SetSeed 7; Get-Random | Out-Null; Write-Host (Get-Random -Maximum 1000)',
    "$null = Get-Random -SetSeed 7; try { throw 'x' } catch { (Get-Random).GetHashCode() | Out-Null; Write-Host 'rest' }; Write-Host (Get-Random -Maximum 1000)",
    'foreach ($s in \'5\', \'a\') { $y = $([int]$s); Write-Host "[$y]" }',
    "$ExecutionContext.InvokeCommand.PreCommandLookupAction = { param($n, $e) if ($n -eq 'Get-Random') { $e.CommandScriptBlock = { throw 'hijack' } } }; try { throw 'x' } catch { Get-Random; Write-Host 'rest' }; Write-Host 'after'",
    "$ExecutionContext.SessionState.PSVariable.Set('PSDefaultParameterValues', @{ 'Get-Random:Maximum' = 0 }); try { throw 'x' } catch { (Get-Random).GetHashCode() | Out-Null; Write-Host 'rest' }; Write-Host 'after'",
    "$ExecutionContext.SessionState.PSVariable.Set('PSDefaultParameterValues', @{ '*:ErrorAction' = 'SilentlyContinue' }); function f { [CmdletBinding()] param() throw 'x'; Write-Host 'f-after' }; f; Write-Host 'after'",
    "$ExecutionContext.SessionState.PSVariable.Set('ErrorActionPreference', 0); throw 'boom'; Write-Host 'after'",
    "function f { [CmdletBinding()] param(); $null = [int]'a'; Write-Host 'f-rest' }; f -ErrorAction Stop; Write-Host 'after'",
    "$x = 'one'; try { throw 'q' } catch { $x = 'two'; & { $null = [int]'a' }; $x = 'three' }; Write-Host $x",
    "function f { $script:x = 'one'; $null = [int]'a'; $script:x = 'two' }; try { f } catch { }; Write-Host $script:x",
    "Write-Host ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SGVs!bG8=')))",
    "$k = 'one'; try { $b = [Convert]::FromBase64String('!!'); $k = 'two' } catch { }; Write-Host $k",
    "[psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')::Add('System.Math', [string]); "
    "iex 'Write-Host ([System.Math].FullName)'",
    "[psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')::Add('System.Math', [string]); "
    "iex 'try { throw ''x'' } catch { $k = [System.Math]::Sqrt(36); Write-Host ''rest'' }; Write-Host ''after'''",
    "try { try { $null = [int]'a' } finally { }; Write-Host 'rest' } finally { }; Write-Host 'after'",
    "trap { continue }; if ($Host) { trap [System.IO.IOException] { continue }; $null = [int]'a'; Write-Host 'rest' }; Write-Host 'after'",
    "try { try { throw 'x' } finally { $null = [int]'a' } } finally { }; Write-Host 'after'",
    "try { throw 'x' } catch { if ($Host) { $null = [int]'a'; Write-Host 'rest' } }; Write-Host 'after'",
    "try { throw 'x'; trap { Write-Host 'T'; break } } catch { }; Write-Host 'after'",
    "try { throw 'y' } catch { try { throw 'x' } finally { $null = [int]'a' } }; Write-Host 'after'",
    "try { $null = [int]'a' } finally { Write-Host $? }",
    "try { $null = [int]'a' } catch [System.Management.Automation.RuntimeException] { Write-Host 'R' } catch [System.InvalidCastException] { Write-Host 'I' }; Write-Host 'after'",
    "try { $null = [int]'a' } catch [System.Management.Automation.RuntimeException] { Write-Host 'R' } catch [System.Exception] { Write-Host 'E' }; Write-Host 'after'",
    "try { foreach ($i in 1, 2) { Write-Host 'm'; $null = [int]'a' } } catch { }; Write-Host 'after'",
    "trap { continue }; $x = 1; $x = [int]'a'; throw 'y'; Write-Host $x",
    "function f { trap { continue }; $x = 'one'; $x = [int]'a'; throw 'y'; Write-Host $x }; f",
    '$port = 80; $port = [int]\'x\'; Write-Host "port $port"',
    'function f { $port = 80; $port = [int]\'x\'; Write-Host "port $port" }; f',
    "try { try { return } finally { $null = [int]'a' } } catch { }; Write-Host 'after'",
    'foreach ($i in 1, 2) { try { try { continue } finally { $null = [int]\'a\' } } catch { }; Write-Host "m$i" }; Write-Host \'after\'',
    "function f { try { try { return 'r' } finally { $null = [int]'a' } } catch { }; 'tail' }; Write-Host (f)",
    "try { try { if ($Host) { exit } } finally { $null = [int]'a' } } catch { }; Write-Host 'after'",
    "function g { $null = [int]'a'; Write-Host 'in' }; try { throw 'x' } catch { g }; Write-Host 'after'",
    "try { throw 'x' } catch { & { $null = [int]'a'; Write-Host 'in' } }; Write-Host 'after'",
    "try { throw 'x' } catch { 1 | ForEach-Object { $null = [int]'a'; Write-Host 'in' } }; Write-Host 'after'",
    "function f { $null = [int]'b' }; trap { Write-Host 'T'; $null = [int]'a'; continue }; f; Write-Host 'after'",
    "trap { Write-Host 'T'; $null = [int]'a'; continue }; & { $null = [int]'b' }; Write-Host 'after'",
    "trap { continue }; try { if ($Host) { return } } finally { $null = [int]'a' }; Write-Host 'after'",
    "try { throw 'x' } catch { switch (1) { ([int]'a') { } }; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { switch -Regex ('a') { '[' { } }; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { switch -Wildcard ('a') { '[' { } }; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { New-Object Foo.Bar; Write-Host 'rest' }; Write-Host 'after'",
    "try { throw 'x' } catch { Get-Random -Bogus 1; Write-Host 'rest' }; Write-Host 'after'",
    "[int]$i = 0; try { throw 'x' } catch { foreach ($i in 'a') { }; Write-Host 'rest' }; Write-Host 'after'",
    "$s = $env:COMPUTERNAME; try { trap { $null = [int]$s; continue }; Invoke-Nonexistent; Write-Host 'rest' } catch { Write-Host 'caught' }",
    "$s = $env:COMPUTERNAME; trap { $null = [int]$s; continue }; Invoke-Nonexistent; Write-Host 'rest'",
    "$s = $env:COMPUTERNAME; $t = $env:USERNAME; try { trap { $null = [int]$s; continue }; if ([int]$t) { Write-Host 'x' }; Write-Host 'rest' } catch { Write-Host 'caught' }",
    "trap { Write-Host 'T'; $null = [int]'a'; continue }; Get-Item -BogusParam foo; Write-Host 'after'",
    #: What the one answer to whether a line can fail rests on: the calls the facts cover beyond
    #: what their witnesses measure, stores that may or may not fail, a read strict mode fails
    #: after a removal, calls standing before and after their definition, a typed `trap` that
    #: declines under `SilentlyContinue`, and lines that may or may not fail under a `trap`.
    'foreach ($n in 0, 1, 2147483647) { $t = 1, 2, 3 | Select-Object -First $n; Write-Output (,$t) }',
    "try { $null = 1, 2 | Select-Object -First -1; Write-Output 'ok' } catch { Write-Output 'caught' }",
    "Write-Host 'a'; Write-Host 1; Write-Host; Write-Output 'after'",
    "$InformationPreference = 'Stop'; try { Write-Host 'a'; Write-Output 'ok' } catch { Write-Output 'caught' }",
    "[int]$v = 1; try { $v = 'abc'; Write-Output 'stored' } catch { Write-Output 'caught' }; Write-Output $v",
    "$o = @{ Name = 'v'; Value = 1; Option = 'ReadOnly' }; New-Variable @o; try { $v = 5; Write-Output 'stored' } catch { Write-Output 'caught' }",
    "try { $VerbosePreference = 'bogus'; Write-Output 'stored' } catch { Write-Output 'caught' }",
    "try { $MaximumHistoryCount = -5; Write-Output 'stored' } catch { Write-Output 'caught' }",
    "[int]$v = 1; . { $v = 'abc' }; Write-Output $v",
    "Set-StrictMode -Version 1; $v = 1; Remove-Variable v; try { $null = $v; Write-Output 'read' } catch { Write-Output 'caught' }",
    "trap { Write-Output 'T'; continue }; f1; function f1 { }; Write-Output 'after'",
    "function f2 { trap { Write-Output 'T'; continue }; f1 }; f2; function f1 { }; f2; Write-Output 'after'",
    "$ErrorActionPreference = 'SilentlyContinue'; if ($true) { trap [System.IO.IOException] { continue }; throw 'x' }; Write-Output 'after'",
    "[int]$v1 = 1; if ($args.Count -ge 0) { trap { Write-Output 'T'; continue }; $v1 = 'abc' }; Write-Output 'after'",
    "trap { continue }; if ($True) { $null = [int]$env:COMPUTERNAME; Write-Host 'tail' }; Write-Host 'next'",
    "trap { continue }; for ($i = 0; $True; $i++) { $null = [int]$env:COMPUTERNAME; Write-Host 'tail'; break }; Write-Host 'next'",
    "trap { continue }; switch (1) { 1 { $null = [int]$env:COMPUTERNAME; Write-Host 'tail' } }; Write-Host 'next'",
    "try { $x = 1; $x = [int]$env:COMPUTERNAME } catch { Write-Host 'caught' }; Write-Host $x",
    "$p = @('a'); function f1 { $null = [int]$p[0]; Write-Host 'm1' }; trap { continue }; f1; Write-Host 'm2'",
    "$x = 'a'; foreach ($i in 1, 2) { try { break } finally { $x = 'b' }; return }; Write-Host $x",
    "$x = 'a'; try { try { throw 'x' } finally { $x = 'b' } } catch { Write-Host $x }",
    "$ErrorActionPreference = 'Stop'; $x = 'a'; try { trap { }; $x = 'b'; $null = [int]'z'; $x = 'c' } catch { Write-Host 'caught' }; Write-Host $x",
    "$x = 0; try { . { $x = 1; $null = [int]$Host.Name; $x = 2 } } catch { }; Write-Host $x",
    "trap { continue }; iex 'throw \"e\"; Write-Host \"tail\"'; Write-Host 'next'",
    "trap { continue }; iex '$null = [int]$Host.Name; Write-Host \"tail\"'; Write-Host 'next'",
    "[int]$i = 0; try { throw 'x' } catch { foreach ($i in 'a') { }; $y = 'r' }; Write-Host $y",
    "$b = 0; foreach ($i in 1) { $b = 1 }; while ($b -ne 2) { switch ($b) { 0 { Write-Host 'zero'; $b = 2 } 1 { Write-Host 'one'; $b = 2 } } }",
    "$s = 0; while ($s -ne -1) { switch ($s) { 0 { Write-Host 'a'; $s = -1 } default { break } } }; Write-Host $s",
    #: What a jump inside a switch clause binds to: the switch itself, unlabelled — a `continue`
    #: ends the clause scan and the loop body runs on past the switch — and the loop a label
    #: names, labelled — a `break` to one leaves that loop from inside the switch. The label a
    #: jump names is spelled with or without its colon and behaves as the one name it is.
    "$o = ''; foreach ($i in 1, 2) { switch (1) { default { continue } }; $o = $o + 'x' }; Write-Host $o",
    "$o = ''; :outer foreach ($i in 1, 2) { switch (1) { default { break outer } }; $o = $o + 'x' }; Write-Host $o",
    "$o = ''; :outer foreach ($i in 1, 2) { switch (1) { default { continue :outer } }; $o = $o + 'x' }; Write-Host $o",
    "$o = ''; :outer foreach ($i in 1, 2) { switch (1) { default { break :outer } }; $o = $o + 'x' }; Write-Host $o",
    ":outer foreach ($i in 1, 2) { break :outer; $o = $o + 'x' }; Write-Host $o",
    ":outer foreach ($i in 1, 2) { continue :outer; $o = $o + 'x' }; Write-Host $o",
    ":outer foreach ($i in 1, 2) { break inner; $o = $o + 'x' }; Write-Host $o",
    ":outer foreach ($i in 1, 2) { switch (1) { default { foreach ($j in 1, 2) { break :outer }; "
    "$o = $o + 'y' } }; $o = $o + 'x' }; Write-Host $o",
    ":s switch (1) { default { break :s; Write-Host 'tail' } }; Write-Host 'next'",

    #: The rule a replacement template's group references follow, measured: a `$number` is read
    #: whole — `$11` over one group is the literal and not the group a shorter reading names — and
    #: one that names no group is the literal it is written as. A number past what .NET parses is
    #: the `ArgumentException` the call raises, an unbraced `$name` is never a reference, and a
    #: braced reference the pattern never bound is the literal.
    "'a' -replace 'a', '$9'",
    "'ab' -replace '(a)', '$1$11'",
    "'a' -replace 'a', '${xyz}'",
    "'a' -replace 'a', '$xyz'",
    "'ab' -replace '(?<g>a)', '$g'",
    "'a' -replace 'a', '${9}'",
    "'a' -replace 'a', '$2147483647'",
    "'a' -replace 'a', '$2147483648'",
    "'a' -replace 'a', '$4294967295'",
    "'a' -replace 'a', '$4294967296'",
    "'a' -replace 'a', '${" + '9' * 50 + "}'",
    "'ab' -replace '(a)', '$11'",
    "'ab' -replace '(a)(b)', '$2$1'",
    "'a' -replace '(a)', '$09'",
    "'ab' -replace '(x)?a', '${1}q'",
    "'ab' -replace '(x)?a', '$1q'",

    #: A `Convert` reading digits past the width it names is the overflow it raises, which is what
    #: a fold of the call refuses to spell.
    "$t = [Convert]::ToInt32('" + '9' * 25 + "'); Write-Output $t",

    #: A listing or a variable command a function of the same name takes over runs the function, so
    #: neither the listing nor the variable it addresses is what the command would have answered.
    "function Get-Member { 'zzz' }; Write-Output ('abc' | Get-Member -MemberType Method | Where-Object { $_.Name -like 'Clo?e' }).Name",
    "function Get-Variable { 'zzz' }; Write-Output (Get-Variable 'E*t').Value",
    "function Get-Variable { 'zzz' }; $x = 1; Write-Output (Get-Variable x -ValueOnly)",
    "function Get-Item { 'zzz' }; Write-Output (Get-Item 'Variable:E*t').Value",
    "function Set-Variable { Write-Output 'zzz' }; Set-Variable Cf 5; Write-Output $Cf",
    "function Set-Item { Write-Output 'zzz' }; Set-Item Variable:Cf 5; Write-Output $Cf",
    #: A filter narrows a listing on the name of the current object only where it reads that object:
    #: a qualified spelling of it is another variable, and a static read off it names a member of
    #: its type rather than its name.
    "Write-Output ('abc' | Get-Member -MemberType Method | Where-Object { $global:_.Name -ilike 'Clo?e' }).Name",
    "function f { Write-Output ('abc' | Get-Member -MemberType Method | Where-Object { $global:_.Name -ilike 'Clo?e' }).Name }; f",
    "Write-Output ('abc' | Get-Member -MemberType Method | Where-Object { $_::Name -ilike 'Clo?e' }).Name",
    "Write-Output (Get-Command | Where-Object { $script:PSItem.Name -ilike '*w-*ct' }).Name",
    "Write-Output (Get-Command | Where-Object { $_::Name -ilike '*w-*ct' }).Name",
    #: Which qualifiers a variable command reads off the front of the name it is handed, and what
    #: it makes of any other prefix: the variable a listing then finds.
    "Set-Variable 'e:pathext' 5; Write-Output (Get-Variable 'E*t').Name",
    "Set-Variable 'env:zq' 5; Write-Output $env:zq; Write-Output (Get-Variable 'env:zq').Name",
    "Set-Variable 'variable:zq' 5; Write-Output $zq; Write-Output (Get-Variable 'variable:zq').Name",
    "New-Variable 'e:pathext' 5; Write-Output (Get-Item 'Variable:E*t').Name",
    "Set-Item 'Variable:e:pathext' 5; Write-Output (Get-Variable 'E*t').Name",
    "function f { Set-Item 'Variable:global:zq' 5; Write-Output (Get-Variable '*zq').Name }; f; Write-Output $zq",
    "function f { Set-Item 'Variable:global:zq' 5 }; f; Write-Output (Get-Variable '*zq').Name",
    "Set-Variable 'env:et' 5; Write-Output (Get-Variable 'E*t').Name",
    "$env:Et = 5; Write-Output (Get-Variable 'E*t').Name",
    #: Parameters of a variable command no assignment can carry: a forced write past an option and
    #: a filter on the name.
    "New-Variable x 1 -Option ReadOnly; Set-Item Variable:x 5 -Force; Write-Output $x",
    "$x = 1; Set-Item Variable:x 5 -Exclude x; Write-Output $x",
    #: Input piped into a variable command whose name is bound already.
    "$x = 1; Write-Output (123 | Get-Variable x -ValueOnly); Write-Output 'after'",
    "$x = 1; Write-Output (123 | Get-Variable x).Value",
    "$x = 1; 123 | Set-Variable x -Value 6; Write-Output $x",
    #: A variable command written where its output is used: one that writes nothing, and one that
    #: writes the value out whole rather than one element at a time.
    "Set-Variable x 5 | Out-Null; Write-Output $x",
    "Write-Output (Set-Variable x 5); Write-Output $x",
    "$y = Set-Variable x 5; Write-Output $y; Write-Output $x",
    "$x = 1, 2; Get-Variable x -ValueOnly",
    "$x = 1, 2; Write-Output @(Get-Variable x -ValueOnly).Count",
    "$x = 1, 2; Get-Variable x -ValueOnly | ForEach-Object { 'item' }",
    "$x = 1, 2; Write-Output (Get-Variable x -ValueOnly).Count",
    "$x = 1, 2; $y = Get-Variable x -ValueOnly; Write-Output $y.Count",
    "$x = , 5; Write-Output $(Get-Variable x -ValueOnly).GetType().Name",
    "Get-Variable ExecutionContext -ValueOnly | ForEach-Object { $_.GetType().Name }",
    #: Where `-like` anchors the end of the pattern: the absolute end of the text, or before a final
    #: line break; and whether a wildcard matches a line break.
    "Write-Output (('abc' + [char]10) -like 'abc')",
    "Write-Output (('abc' + [char]10) -like '*c')",
    "function d { param($x) if ($x -like 'abc') { 'yes' } else { 'no' } }; d ('abc' + [char]10)",
    "function d { param($x) if ($x -like 'abc?') { 'yes' } else { 'no' } }; d ('abc' + [char]10)",
    "function d { param($x) if ($x -like 'a*c') { 'yes' } else { 'no' } }; d ('a' + [char]10 + 'c')",
    #: A command missing a mandatory parameter is rejected before it runs where the host cannot ask.
    "Get-Variable -ValueOnly | Out-Null; Write-Output 'after'",
    "Set-Variable -Value 5; Write-Output 'after'",
    "Get-Item -Filter x | Out-Null; Write-Output 'after'",
    "$c = 'a' + [char]0x2019 + '; Write-Host injected; ' + [char]0x2019; Write-Host $c",
    "$s = 1; while ($s -ne 0) { switch ($s) { 1 { $ok = 0; $s = 2 } "
    "2 { if ($ok -eq 0) { $s = 3 } else { $s = 4 } } 3 { Write-Host 'download'; $ok = 1; $s = 2 } "
    "4 { Write-Host 'run payload'; $s = 0 } } }",
    "$s = 1; while ($s -ne 0) { switch ($s) { 1 { $k = 0; $s = 2 } "
    "2 { if ($k -lt 1) { $t = 'a'; $s = 3 } else { $s = 0 } } 3 { if ($t -eq 'A') { $s = 4 } else { $s = 5 } } "
    "4 { Write-Host 'upper'; $k = 1; $s = 6 } 5 { Write-Host 'lower'; $k = 1; $s = 6 } 6 { $s = 2 } } }",
    'function f { $b = New-Object char[] 2; $b[0] = 72; $b[1] = 105; -join $b }; Write-Host (f)',
    "function g([int]$k) { $k + 1 }; Write-Host (g '41')",
    'function f { $a = 1L; $a -shl 40 }; Write-Host (f)',
    "function Write-Warning { iex '}{' }; & { Write-Warning 'real' }",
    "$x = iex '$a = 5'; Write-Host \"[$x]\"",
    'param($b) $a = 0; $x = $b + "$($a = 1)" + $a; Write-Host $x',
    'param($s) trap { continue }; $y = "a$($x = [int]$s)b"; Write-Host $x $y',
    '$n = 0x10; Write-Host $n',
    "$café = 'x'; Write-Host $café",
    'Write-Host --% a $b; Write-Host c',
    "Set-Alias zzq Write-Host; 1 | ForEach-Object { Set-Alias zzq Write-Output }; zzq 'x'",
    "Set-Alias zzq Write-Host; & { Set-Alias zzq Write-Output }; zzq 'x'",
    "Set-Alias zzq Write-Host; . { Set-Alias zzq Write-Output }; zzq 'x'",
    "Set-Alias zzq Write-Host; & { 1 | ForEach-Object { Set-Alias zzq Write-Output }; zzq 'x' }",
    "Set-Alias zzq Write-Host; @() | ForEach-Object { Set-Alias zzq Write-Output }; zzq 'x'",
    "Set-Alias zzq Write-Host; & { Set-Alias -Scope Script zzq Write-Output }; $v = zzq 'x'; Write-Host \"[$v]\"",
    "Set-Alias zzq Write-Host; & { Set-Alias zzq Write-Output -Scope Global }; $v = zzq 'x'; Write-Host \"[$v]\"",
    "Set-Alias zzq Write-Host; function f { Set-Alias zzq Write-Output -Scope 1 }; f; $v = zzq 'x'; Write-Host \"[$v]\"",
    "Set-Alias -Option AllScope zzq Write-Host; zzq 'x'",
    "function zzk { Write-Host 'k' }; Set-Alias -Force -Option AllScope % zzk; 1..2 | % { Write-Host 'x' }",
    "Set-Alias zzx iex; Invoke-Command -ScriptBlock { zzx '$y = 1' }; Write-Host \"[$y]\"",
    "Set-Alias zzx iex; Invoke-Command -NoNewScope -ScriptBlock { zzx '$y = 1' }; Write-Host \"[$y]\"",
    "Set-Alias zzv Set-Variable; Invoke-Command -ScriptBlock { zzv y 1 }; Write-Host \"[$y]\"",
    "Set-Alias zzx iex; & ([scriptblock]::Create('zzx ''$y = 1''')); Write-Host \"[$y]\"",
    "Set-Alias zzx iex; function f { iex 'zzx ''$y = 1''' }; f; Write-Host \"[$y]\"",
    "Set-Item alias:zzx iex; Invoke-Command -ScriptBlock { zzx '$y = 1' }; Write-Host \"[$y]\"",
    "$x = 'a'; Invoke-Command -ScriptBlock { $x = 'b'; Write-Host $x }; Write-Host $x",
    "$x = 'a'; Invoke-Command -NoNewScope -ScriptBlock { $x = 'b'; Write-Host $x }; Write-Host $x",
    "& 'Microsoft.PowerShell.Utility\\Set-Alias' echo Write-Host -Option AllScope -Force; echo 'x'",
    "Microsoft.PowerShell.Utility\\Set-Alias zzq Write-Host; zzq 'x'",
    "function Set-Alias { Write-Host 'f' }; Microsoft.PowerShell.Utility\\Set-Alias zzq Write-Host; zzq 'x'",
    "function Write-Host { Write-Output 'f' }; Microsoft.PowerShell.Utility\\Write-Host 'x'",
    "Set-Alias Write-Output Write-Host; $v = Microsoft.PowerShell.Utility\\Write-Output 'x'; Write-Host \"[$v]\"",
    "$v = Microsoft.PowerShell.Utility\\Write-Output 'x'; Write-Host $v",
    "Microsoft.PowerShell.Core\\Write-Host 'x'; Write-Host 'after'",
    "$x = 'secret'; $x = 'b'; Write-Output (Get-Content variable:x)",
    "Set-Variable x 'a' -Option ReadOnly; $x = 'b'; Write-Host $x",
    "trap { continue }; $v = 'orig'; if ($Host) { $null = [int]'x'; foreach ($v in 1, 2) { } }; Write-Host $v",
    "'x' | Get-Variable -Name { Write-Host 'ran'; 'Host' } | Out-Null",
    "$c = [char[]]('x', 'y'); $sr = [IO.StringReader]::new('ab'); $null = $sr.ReadBlock($c, 0, 2); "
    "Write-Output ($c -join '')",
    "switch -r ('abc') { 'b' { Write-Host 'regex' } default { Write-Host 'none' } }",
    "$s = [char]27 + 'x'; Write-Output $s",
    '$c = "x`n" + [char]0x201C + "`ny"; Write-Output $c',
    "& ('Write-Outpu' + [char]0x2019) 1",
    inspect.cleandoc("""
        $h = @'
        '@
        Write-Host 'after'
    """),
    "function d { $k = 104, 105; $o = ''; $i = 0; while ($i -lt $k.Count) { $o += [char]$k[$i]; $i++ }; $o }; "
    'Write-Host (d)',
    "function f { $p = 'a,b' -split ','; $p[0] = 5; $p[0] + 1 }; Write-Host (f)",
    "function f { $b = [Convert]::FromBase64String('QQ=='); $b[0] -shl 7 }; Write-Host (f)",
    'function g { }; function f { $x = g; @($x).Count }; Write-Host (f)',
    "function f { $a = @(1, 2); $a[0] = '5'; $a[0] + 1 }; Write-Host (f)",
    'function f { $k = 1, 2; $b = $null; $b += $k; $b[0] = 9; $k[0] }; Write-Host (f)',
    'function f { $i = 1, 2; $o = @(0) + (,$i); $o[1][0] = 9; $i[0] }; Write-Host (f)',
    "function f { 1.0d }; Write-Host ('x' + (f))",
    "function f { $s = ''; for ($i = 0; $i -lt 5000; $i++) { $s += 'a' }; $s.Length }; Write-Host (f)",
    'function f($a) { $a + 1 }; Write-Host (f 1); Write-Host (f 2)',
    'function f { ,(New-Object int[] 2) }; $x = f; $y = f; $x[0] = 5; Write-Host $y[0]',
    'function f { 1 }; Write-Host (f); function f { 2 }; Write-Host (f)',
    #: How a function call binds its arguments: by name, by a prefix of the name, as a switch, by
    #: position into what names left over, through a parameter's type and default, and what the
    #: host does with a name no parameter has.
    "function g($a, $b) { $a + $b }; Write-Host (g -b:'x' 'y')",
    "function g($a, $b) { $a + $b }; Write-Host (g -b 'x' 'y')",
    'function g($a, $b) { "$a|$b" }; Write-Host (g -A 1 2)',
    "function g([switch]$v, $a) { \"$v|$a\" }; Write-Host (g -v 'x')",
    "function g([switch]$v, $a) { \"$v|$a\" }; Write-Host (g -v:$false 'x')",
    "function g([switch]$v) { \"$v|$args\" }; Write-Host (g 'x')",
    "function g($bar) { \"v$bar\" }; Write-Host (g -b 'x')",
    "function g($bar, $baz) { \"v$bar\" }; Write-Host (g -ba 'x')",
    "function g($a) { \"a$a\" }; Write-Host (g -zzz 'x')",
    'function g($a) { "$a|$($args.Count)" }; Write-Host (g -a 1 -b 2)',
    "function g($a) { \"a$a|$args\" }; Write-Host (g 'x' 'y')",
    "function g { [CmdletBinding()] param($a) \"a$a\" }; Write-Host (g 'x' 'y')",
    'function g($a) { "[$a]" }; Write-Host (g -a)',
    'function g([string]$s) { $s + 1 }; Write-Host (g 5)',
    "function g([int]$k) { $k + 1 }; Write-Host (g 'abc')",
    "function g([int]$a = '5') { $a + 1 }; Write-Host (g)",
    'function g($a) { "$($args.Count)|$($null -eq $args)" }; Write-Host (g 1)',
    'function g { "$($args.Count)|$($null -eq $args)|$($args.GetType().Name)" }; Write-Host (g)',
    'function g { [CmdletBinding()] param($a, $b) "$a|$b|$($args.Count)|$($null -eq $args)" }; '
    'Write-Host (g 1 2)',
    "function g { param([Parameter(Mandatory)] $a) \"[$a]\" }; Write-Host (g 'x')",
    "function g { [CmdletBinding()] param($eval) \"[$eval]\" }; Write-Host (g -e 'x')",
    #: What `Invoke-Expression` does with text that does not parse: it reports the error and the
    #: script runs on.
    "Invoke-Expression '}{'; Write-Host 'after'",
    "& { Invoke-Expression '}{' }; Write-Host 'after'",
    "$x = Invoke-Expression '}{'; Write-Host \"[$x]\"",
    #: What `Invoke-Expression` does with text whose first word is a run of `!`.
    "Invoke-Expression '!!!###@@@'; Write-Host 'after'",
    #: Whether an error raised by code that `Invoke-Expression` runs, or that stands in a `$( )`,
    #: parentheses or `@( )`, ends the statement holding it, and so an assignment there.
    "function f { Invoke-Expression '[int]''a''' }; $x = 5; $x = f; Write-Host \"[$x]\"",
    "$x = 5; $x = Invoke-Expression '[int]''a'''; Write-Host \"[$x]\"",
    "$x = 5; $x = Invoke-Expression 'Write-Output 1; [int]''a'''; Write-Host \"[$x]\"",
    "$x = 5; $x = $([int]'a'); Write-Host \"[$x]\"",
    "$x = 5; $x = ([int]'a'); Write-Host \"[$x]\"",
    "$x = 5; $x = $(Write-Output 1; [int]'a'); Write-Host \"[$x]\"",
    "$x = 5; $x = @([int]'a'); Write-Host \"[$x]\"",
    "$x = 5; $x = Invoke-Expression ($([int]'a')); Write-Host \"[$x]\"",
    "$x = 5; $x = Invoke-Expression ([int]'a'); Write-Host \"[$x]\"",
    "Invoke-Expression ($([int]'a')); Write-Host 'after'",
    "Invoke-Expression ([int]'a'); Write-Host 'after'",
    #: What a split keeps of a group that takes no part in a match, and what reading a member off
    #: the matches of a search that finds none gives.
    "Write-Output ('ab' -split '(x)?b').Count; Write-Output ('ab' -split '(x)?b')",
    "Write-Output ('a1b' -split '(1)|(2)').Count; Write-Output ('a1b' -split '(1)|(2)')",
    "$v = [regex]::Matches('abc', 'z').Value; Write-Output ($null -eq $v); Write-Output @($v).Count",
    "$v = [regex]::Matches('abc', 'b').Value; Write-Output $v.GetType().Name; Write-Output $v",
    #: What each spelling of a number is read as where it stands as a command argument.
    "function t { foreach ($a in $args) { Write-Output ($a.GetType().Name + ':' + $a) } }; "
    't 16 0x10 1.5 1e3 16L 1kb -5 0x10L 1d 07 .5 5. 0xFFFFFFFF 2147483648 -0x10 1.5e2',
    'function g([string]$s) { $s }; Write-Host (g 0x10)',
    'function g($a) { "[$a]" }; Write-Host (g 0x10)',
    'function g($a) { $a + 1 }; Write-Host (g 0xFFFFFFFF)',
    'function g([byte]$k, [int]$i, [long]$l, [double]$d, [char]$c, [decimal]$m, [string[]]$t) { '
    '"$($k.GetType().Name)=$k $($i.GetType().Name)=$i $($l.GetType().Name)=$l '
    '$($d.GetType().Name)=$d $([int]$c) $($m.GetType().Name)=$m $($t.GetType().Name)=$t" }; '
    'Write-Host (g 0x20 0x20 0x20 0x20 0x41 0x20 0x20)',
    #: A function the script also reaches other than by calling it: through the function drive,
    #: which may bind it a second body, or through a lookup of the command table.
    "function K { 'x' }; Write-Host (K); Write-Host ($function:K -ne $Null)",
    "function K { 'x' }; Write-Host (K); Write-Host (Get-Command K).Name",
    "function q { 'a' }; ${function:q} = { 'P' }; Write-Host (q)",
    #: What a call does where the function hands `Invoke-Expression` text that runs nothing, does
    #: not parse, or fails to bind: what the call raises, and whether the statement holding the
    #: call still finishes.
    "function g { Invoke-Expression '' }; g; Write-Host 'after'",
    "function g { Invoke-Expression ' ' }; g; Write-Host 'after'",
    "function g { Invoke-Expression '}{' }; g; Write-Host 'after'",
    "function g { Invoke-Expression '}{'; Write-Host 'rest' }; g; Write-Host 'after'",
    "function g { Invoke-Expression '}{' }; try { g } catch { Write-Host 'caught' }",
    "function g { Invoke-Expression '}{' }; $x = 5; $x = g; Write-Host \"[$x]\"",
    "$x = 5; $x = Invoke-Expression '}{'; Write-Host \"[$x]\"",
    "$x = 5; $x = & { Invoke-Expression '}{' }; Write-Host \"[$x]\"",
    "function g { Invoke-Expression '' }; $x = 5; $x = g; Write-Host \"[$x]\"",
    "$x = 5; $x = & { Invoke-Expression '' }; Write-Host \"[$x]\"",
    "Invoke-Expression ''; Write-Host 'after'",
    "$x = 5; $x = Invoke-Expression ''; Write-Host \"[$x]\"",
    "function g { Invoke-Expression '' }; g; Write-Host $?",
    "Invoke-Expression ''; Write-Host $?",
    "& { Invoke-Expression '' }; Write-Host $?",
    "function g { Invoke-Expression ' ' }; g; Write-Host $?",
    "function g { Invoke-Expression ' ' }; $x = 5; $x = g; Write-Host \"[$x]\"",
    "function g { Invoke-Expression ' '; 'rest' }; Write-Host (g)",
    "function g { Invoke-Expression ' ' }; Write-Host $Error.Count; g; Write-Host $Error.Count",
    "function g { Invoke-Expression '# c' }; g; Write-Host 'after'",
    "function g { Invoke-Expression '<# c #>' }; g; Write-Host 'after'",
    "Write-Error 'e'; Invoke-Expression ' '; Write-Host $?",
    "' ' | Invoke-Expression; Write-Host 'after'",
    "try { Invoke-Expression '# c'; Write-Host 'in' } catch { Write-Host 'caught' }",
    #: A call to a function whose other calls are folded, where it stands piped into or in the body
    #: of a function that stays.
    "function F { Write-Output 'H' }; $y = F; 'x' | F",
    'function F($a) { Write-Output "x$a" }; function G { F (Get-Random -Maximum 1) }; '
    'Write-Host (F 1); G',
    #: The stop-parsing token hands a cmdlet or a function two arguments, `--%` and the rest of the
    #: line as written, up to a `|` outside double quotes; a line that ends in it is followed by a
    #: second one the tool rewrites.
    'Write-Output --% a  b | ForEach-Object { "[$_]" }',
    'function f { Write-Host $args.Count; foreach ($a in $args) { Write-Host "[$a]" } }; '
    'f x --% a $b; c',
    'Write-Output --% "a | b" | ForEach-Object { "[$_]" }',
    "$env:QQ = 'v'; Write-Output --% %QQ% | ForEach-Object { \"[$_]\" }",
    "Write-Output --% a # c\nWrite-Output ('z' + 'y')",
    'Write-Output --% | ForEach-Object { "[$_]" }',
    'Write-Output --%| ForEach-Object { "[$_]" }',
    'Write-Output -- --% a | ForEach-Object { "[$_]" }',
    'Write-Output --%a b | ForEach-Object { "[$_]" }',
    'Write-Output –-% a | ForEach-Object { "[$_]" }',
    "Write-Output --% a `\nWrite-Output ('z' + 'y')",
    'Write-Output --% a & b; c | ForEach-Object { "[$_]" }',
    "$v = 'q'; Write-Output $v --% $v | ForEach-Object { \"[$_]\" }",
    'Write-Output --% a\t| ForEach-Object { "[$_]" }',
    "Write-Output --% 'a b' | ForEach-Object { \"[$_]\" }",
    "Write-Output --% \"a | b | ForEach-Object { \"[$_]\" }\nWrite-Output ('z' + 'y')",
    "Write-Host (Write-Output --% a\n)\nWrite-Output ('z' + 'y')",
    'Write-Output 2>&1 --% a | ForEach-Object { "[$_]" }',
    "Write-Output --% a  \"b | $c\" # $d\nWrite-Output ('z' + 'y')",
    #: Shapes from the 2026-12 review that were never run before.
    '$qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq = $args.Count; '
    'function f { Write-Host $script:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq }; f',
    'function f { param($qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq) '
    'Write-Host "[$qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq]" }; '
    'f -qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq 5',
    "function g { 'one' }; function f { g }; function g { 'two' }; $r = f; Write-Host $r",
    "Set-Alias g Write-Output; function g { 'x' }; function b { g 'y' }; Write-Host (b)",
    "function New-Object { 'mine' }; function f { New-Object byte[] 2 }; Write-Host (f)",
    "$v = Get-Variable ErrorActionPreference; $v.Value = 0; throw 'x'; Write-Host 'after'",
    "$ExecutionContext.SessionState.PSVariable.Get('ErrorActionPreference').Value = 0; throw 'x'; "
    "Write-Host 'after'",
    '$x = $args.Count; Write-Host ((1, $x, 3)[0, 1] + (5, 6)).Count',
    "$ic = $ExecutionContext.InvokeCommand; function Payload { Write-Host 'boom' }; "
    "$null = $ic.InvokeScript(@('Payload')[(Get-Random -Maximum 1)])",
    "$ic = $ExecutionContext.InvokeCommand; function Payload { 'boom' }; "
    "Write-Host $ic.ExpandString('$(Payload)')",
    'function Invoke-It { [CmdletBinding()] param() '
    "$null = $PSCmdlet.InvokeCommand.InvokeScript(@('Payload')[(Get-Random -Maximum 1)]) }; "
    "function Payload { Write-Host 'boom' }; Invoke-It",
    'Write-Output ~abc | ForEach-Object { "[$_]" }',
    'Write-Output ^http | ForEach-Object { "[$_]" }',
    'Write-Output €100 | ForEach-Object { "[$_]" }',
    "Set-Alias zz Write-Output; $sb = [scriptblock]::Create(@('Set-Alias zz Write-Host')[(Get-Random -Maximum 1)]); "
    "Invoke-Command -NoNewScope -ScriptBlock $sb; $v = zz 'hello'; Write-Host \"[$v]\"",
    "Write-Host ([Text.Encoding]::UTF16.GetString([byte[]](65, 0))); Write-Host 'after'",
    "Write-Host ([Text.Encoding]::Latin1.GetString([byte[]](72, 105))); Write-Host 'after'",
    'Write-Host ([Text.Encoding]::Default.GetString([byte[]](0x80)))',
    "Set-StrictMode -Version 2; try { Write-Host 'abc'.Foo } catch { Write-Host 'caught' }",
    "function f { [Alias('Get-Date')] param() Write-Host 'boom' }; $null = Get-Date",
    "Write-Host ('{0:X}' -f '255')",
    "Write-Host ('{0:X}' -f -1L)",
    "Write-Host ('a{b' -f 1); Write-Host 'after'",
    "Write-Host ('stra' + [char]0xDF + 'e').ToUpper().Length",
    "Write-Host ([char]0x1C + 'abc').Trim().Length",
    "Write-Host 'abc'.Replace('', 'x'); Write-Host 'after'",
    "Write-Host 'abc'.Substring(1, -1); Write-Host 'after'",
    "Write-Host 'abc'.Remove(3); Write-Host 'after'",
    "Write-Host 'a b'.Split('').Count",
    '$a = 1\r$b = 2\rWrite-Host $a $b',
    "# c\rWrite-Host 'x'",
    "function Get-ChildItem { [CmdletBinding()] param($Pathx) Write-Host \"fn:$Pathx\" }; gci -Pa 'v'",
    "Write-Error 'e' -ErrorAction SilentlyContinue; Set-Alias zzq Write-Host; $s = ${variable:?}; zzq $s",
    "Set-Alias zzq Write-Host; zzq 'a'; "
    "Write-Output ($null -ne $ExecutionContext.InvokeCommand.GetCommand('zzq', 'Alias'))",
    "try { [Convert].GetMethod('FromBase64String', [type[]]@([string])).Invoke($Null, @('!')) } "
    'catch { Write-Host $_.Exception.InnerException.GetType().Name }',
    "Write-Host ([regex]::Replace('abc', '(b)', '[$1]', 4))",
    "Write-Host ([regex]::Replace('ab', 'a|ab', 'x', 'RightToLeft'))",
    "Write-Host ('abc' -replace '[a-z-[aeiou]]', 'x')",
    "Write-Host ('a{,3}' -replace 'a{,3}', 'x')",
    "Write-Host ([BitConverter]::ToString([byte[]](1, 2), 2, 0)); Write-Host 'after'",
    '$ErrorView = Get-Item .; Write-Host ($ErrorView | Get-Member)[0].Name',
    "[object]$q = 'abc'; Write-Host ($q | Get-Member)[0].Name",
    "$cmp = [Collections.Generic.Comparer[int]]::Create([Comparison[int]]{ param($a, $b) Write-Host 'cmp'; 0 }); "
    '$null = [Array]::BinarySearch(@(1, 2, 3), 2, $cmp)',
    "$l = [Lazy[object]]::new([Func[object]]{ Write-Host 'made'; 1 }); "
    '$l | Select-Object -ExpandProperty Value | Out-Null',
    '$e = (1, 2, 3).GetEnumerator(); $e | Out-Null; Write-Host $e.MoveNext()',
    "function Payload { Write-Host 'boom' }; $sb = [System.Management.Automation.Language.Parser]::ParseInput("
    "@('Payload')[(Get-Random -Maximum 1)], [ref]$null, [ref]$null).GetScriptBlock(); 1 | ForEach-Object -Process $sb",
    "$variable:ExecutionContext.InvokeProvider.Item.Set('function:Get-Date', 'Write-Host boom'); $null = Get-Date",
    "Write-Host ([type]'Foo]Bar'); Write-Host 'after'",
    "$h = @{ToString = 'x'}; try { Write-Host $h.ToString.Invoke() } catch { Write-Host 'caught' }",
    "Write-Host ('x' + (0d * -1))",
    "Write-Output 'a'b | ForEach-Object { \"[$_]\" }",
    #: A gzip payload behind `Invoke-Expression`, compressed by 5.1: text with a UTF-8 byte order
    #: mark, UTF-16 text read through an encoding held in a variable, and a stream opened to compress.
    'iex (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,'
    "[Convert]::FromBase64String('H4sIAAAAAAAEAHu/e394UWZJqq5HfnGJQkYmAK/hUkwQAAAA'))), "
    '[IO.Compression.CompressionMode]::Decompress)))).ReadToEnd()',
    '$e = [Text.Encoding]::Unicode; '
    'iex (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,'
    "[Convert]::FromBase64String('H4sIAAAAAAAEAAtnKGLIZChhSGXQZfBgyGcoBrIVGDKAYgD/LG9HGgAAAA=='))), "
    '[IO.Compression.CompressionMode]::Decompress)), $e)).ReadToEnd()',
    'iex (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(,'
    "[Convert]::FromBase64String('H4sIAAAAAAAEAAsvyixJ1fXILy5RyMgEAAUDLmYNAAAA'))), "
    "[IO.Compression.CompressionMode]::Compress)))).ReadToEnd(); Write-Host 'after'",
    #: A SecureString 5.1 encrypted under the key 1..16, handed to a credential: the plaintext `pw`,
    #: and one with a letter outside Latin-1 (`'Pw' + [char]0x416 + '1'`).
    "$s = '76492d1116743f0423413b16050a5345MgB8AEwAcwB1AE0AdABUAEgATwA1ADMARwA4AG8AbQBvADUAMgBsAGYAZgBo"
    'AEEAPQA9AHwAOAA1AGEAZQBiAGYANQA5ADAAOQBhADkANgAxADkAMgBjADUAZgBmADUANgA0ADkAZABmADEAMQBiAGYAZABmAA'
    "==' | ConvertTo-SecureString -Key (1..16); $c = New-Object PSCredential('u', $s); "
    'Write-Host $c.GetNetworkCredential().Password',
    "$s = '76492d1116743f0423413b16050a5345MgB8AFUATwB2AG4ASAAyADEAZwBJADkAawBkADIAcQB4ADYAQwAxACsAawBG"
    'AFEAPQA9AHwAYgBlAGYAMAA3ADcANAA4ADUAZgAxAGIAOABlAGUANQAyADIANwBhAGYAMAA0AGMAYQAwADIAOQA1ADMAYgBhAA'
    "==' | ConvertTo-SecureString -Key (1..16); $c = New-Object PSCredential('u', $s); "
    'Write-Host $c.GetNetworkCredential().Password',
    "function g { 'abc'; $() }; function f { $r = g; $r.Length }; Write-Host (f)",
    'function f { @($()).Count }; Write-Host (f)',
    "function g { 'abc'; $($x = 1) }; function f { $r = g; $r.Length }; Write-Host (f)",
    'function f { @($($x = 1)).Count }; Write-Host (f)',
    'function f { ($i++) }; $x = f; Write-Host ($x -eq $null)',
    "function g { }; function f { switch (g) { default { 'd' } } }; $r = f; Write-Host \"[$r]\"",
    "function f { $a = @(0, 0, 0); $i = 0; $a[$i] = ($i = 2); $a -join ',' }; Write-Host (f)",
    "$s = 'x' + $ErrorView; Write-Host $s; $ErrorView = 'CategoryView'; Write-Host $ErrorView",
    'function f { @(0.0).Contains(-0.0) }; Write-Host (f)',
    "switch (0.1d) { 0.1 { Write-Host 'A' } default { Write-Host 'B' } }",
    "function Get-Key { 'old' }; trap { $k = Get-Key; Write-Host $k; continue }; "
    "function Get-Key { 'new' }; throw 'boom'",
    "function Inv'oke-Th'ing { Write-Host 'x' }; Invoke-Thing",
    "Invoke-Expression \"Write-Host 'abc\"\nWrite-Host 'after'",
    "$s = [char]56832 + 'a'; $h = @{ k = $s }; Write-Host ([int]$h.k[0]) $h.k.Length",
    "function New-Object { 'mine' }; $r = 1 | ForEach-Object { New-Object byte[] 2 }; Write-Host $r.Count",
    "function f { (-split '').Count }; Write-Host (f)",
    "$s = [string]::Join('-', @($null, 'b', 'c')); Write-Host \"[$s]\"",
    "Write-Host ('Stra' + [char]0xDF + 'e').StartsWith('Strasse')",
    '$h = @"\na""b\n"@\nWrite-Host $h.Length',
    "switch –regex ('abc') { 'a.c' { Write-Host 'hit' } default { Write-Host 'miss' } }",
    "function fq { 'a'; $x = $(return 'b'); 'c' }; $v = fq; Write-Host $v",
    'function f([int]$n) { $n = $n / 2; $n }; Write-Host (f 5)',
    'function f { ,(1, 2) }; $n = 0; foreach ($x in f) { $n++ }; Write-Host $n',
    "function K { 'a' }; Set-Item function:K { 'b' }; Write-Host (K)",
    "function f { 1 }; iex 'function f { 2 }'; $a = f; Write-Host $a",
    '1, 2 | % { $PSItem = 9; $_ }',
    'Set-StrictMode -Version Latest; Function F ([String]$s) { For ($i = 1; $i -lt $s.Length - 1; $i += 2) '
    "{ $r += $s.Substring($i, 1) }; $r }; $x = F 'HaEbLcLdOeX'; Write-Output $x",
    "$x = '$y = 5' | iex; Write-Host \"[$x]\" $y",
    "Invoke-Expression (Invoke-Expression '[int]''a'''); Write-Host $Error.Count",
    "& 'Wri`te-Host' 'x'",
    "$x = 'a' + `\r'b'\rWrite-Host $x",
    'Set-Alias step Write-Host; 1..3 | ForEach-Object { step $_; Set-Alias step Write-Output }',
    'Set-Alias zzq Write-Output; & { Set-Alias zzq Write-Host -Scope 1 }; zzq 1',
    "Write-Error 'e' -ErrorAction SilentlyContinue; Set-Alias zzq Write-Host; "
    "$s = Get-Variable '?' -ValueOnly; zzq $s",
    'Set-Alias zzq Write-Host; $p = @{ NoNewScope = $true }; '
    "Invoke-Command @p -ScriptBlock { Set-Alias zzq Write-Output }; zzq 'x'",
    "Set-Variable -Name ('{1}{0}' -f 'b', 'a') -Value 'x' -Option Constant; $ab = 'y'; Write-Host $ab",
    "Set-Variable OFS '-' -Option ReadOnly; $OFS = '+'; Write-Output ([string]@(1, 2))",
    "$OFS = '-'; $false -and ($OFS = '+'); Write-Output ([string]@(1, 2))",
    "function f { 'x' }; $a = f; iex 'f'; Write-Host $a",
    "iex 'function ForEach-Object { \"hijack\" }'; "
    "iex ('V3JpdGUtSG9zdCAx' | % { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) })",
    "Write-Host ('ab' -replace '(a)|(b)', '[$+]')",
    "Write-Host ('aaa' -split 'a{4294967295}')",
    'function g { ,(1, 2) }; $t = @(& { return g }); Write-Host $t.Count',
)


_ACCELERATORS = (
    "$t = [psobject].Assembly.GetType(''System.Management.Automation.TypeAccelerators'')"
)

_CONVERTER = (
    'class Conv : System.Management.Automation.PSTypeConverter { '
    '[bool] CanConvertFrom([object]$s, [Type]$t) { return $true } '
    '[object] ConvertFrom([object]$s, [Type]$t, [IFormatProvider]$p, [bool]$i) { '
    "Write-Host 'HIJACKED'; return 7 } "
    '[bool] CanConvertTo([object]$s, [Type]$t) { return $true } '
    '[object] ConvertTo([object]$s, [Type]$t, [IFormatProvider]$p, [bool]$i) { '
    "Write-Host 'HIJACKED'; return 7 } }; "
    'Update-TypeData -TypeName System.Int32 -TypeConverter Conv; '
)

CAST_AFTER_A_REPOINTED_ACCELERATOR = (
    F"$p = '{_ACCELERATORS}; [void]$t::Remove(''int''); "
    "$t::Add(''int'', [string])'; Invoke-Expression $p; "
    "$q = [Int]'45' + 5; Write-Host $q"
)

CAST_TO_AN_ACCELERATOR_A_PAYLOAD_ADDED = (
    F"$p = '{_ACCELERATORS}; [void]$t::Add(''zzint'', [string])'; Invoke-Expression $p; "
    "Write-Host ([zzint]'45' + 5)"
)

CAST_OF_A_CONSTANT_AFTER_A_PLANTED_CONVERTER = F"{_CONVERTER}$q = [Int]'45' + 5; Write-Host $q"

CAST_OF_A_VALUE_AFTER_A_PLANTED_CONVERTER = (
    F'{_CONVERTER}$q = [Int]$env:ZZQ45 + 5; Write-Host $q; Write-Output (1 + 1)'
)


#: The scripts a host-free ledger's beliefs about 5.1 rest on, each of which is run so that the
#: belief is measured rather than remembered. Same rule as `BEHAVIOURS`: synthetic, small, safe, and
#: the deobfuscation differential is quantified over these too, since a script written to catch a
#: change of meaning is the last one that should go unchecked for it.
#:
#: Most are the corruption entry's own script, so that what is measured is what is deobfuscated.
#: The rest are witnesses written for a belief whose own script cannot be run — one that states a
#: possibility rather than an outcome, such as "the string `Invoke-Expression` runs may carry a
#: write". A witness makes the mechanism happen instead of leaving it open, which is the part a
#: host can answer.
#:
#: A fold the tool does not take belongs here as much as a corruption does. Such an entry states
#: what the folded script would have to write, and the value it names is only worth asserting in a
#: host-free test once a host has said it — so the backlog entries of
#: `test/lib/scripts/ps1/deobfuscation/test_folding.py` are carried here beside the ledger's.
CLAIMS: tuple[str, ...] = (
    'function dec($d, $k) { $o = @(0) * $d.Length; '
    'for ($i = 0; $i -lt $d.Length; $i++) { $o[$i] = $d[$i] -bxor $k[$i % $k.Length] }; $o }; '
    '$key = 1, 2, 3; Write-Output (dec (4, 5, 6) $key)',
    '$bytes = 72, 105; $s = [Text.Encoding]::ASCII.GetString($bytes); Write-Output $s; '
    '$buf = 0, 0; $buf[0] = 7',
    '$y = 1, 2; $z = $y * 2; $z[0] = 9; Write-Output $y',
    '$k = 1, 2, 3; $h = @{ k = $k }; '
    'if ((Get-Random -Maximum 1) -eq 0) { $buf = 0, 0 } else { $buf = 1, 1 }; $buf[0] = 7; '
    'Write-Output $k',
    "$b = 'Write-Host', 'hi'; $z = 0, 0; $z[0] = 1; iex ([string]::Join(' ', $b)); "
    "$n = @('Write-Host $b')[(Get-Random -Maximum 1)]; iex $n",
    "$x = 'a'; . { Remove-Variable x }; Write-Host $x",
    "$x = 'a'; . { New-Variable x 'b' -Force }; Write-Host $x",
    "$x = 'a'; . { Write-Output 'b' -OutVariable x }; Write-Host $x",
    "Set-Variable global:y 'b'; Write-Host $global:y",
    "$x = 'a'; $false -and ($x = 'b'); Write-Host $x",
    "$x = 'a'; $true -or ($x = 'b'); Write-Host $x",
    "$x = @('b', 'a'); [Array]::Sort($x); Write-Host $x[0]",
    "trap { continue }; throw 'e'; Write-Host 'after'",
    "[int]'a'; Write-Host 'after'",
    "trap { continue }; [int]'a'; Write-Host 'after'",
    "trap { continue }; Write-Host 'one'; throw 'e'; Write-Host 'three'",
    "trap { continue }; if ($true) { throw 'e'; Write-Host 'tail' }; Write-Host 'next'",
    "trap { continue }; foreach ($i in 1..2) { throw 'e'; Write-Host 'tail' }; "
    "Write-Host 'next'",
    "trap { continue }; switch (1) { 1 { throw 'e'; Write-Host 'tail' } }; Write-Host 'next'",
    "trap { continue }; try { throw 'e' } catch { throw 'f'; Write-Host 'tail' }; "
    "Write-Host 'next'",
    "if ($true) { trap { continue }; Write-Host 'in'; throw 'e' }; Write-Host 'after'",
    "$x = 'a'; trap { $x = 'b'; continue }; throw 'e'; Write-Host $x",
    "trap { Write-Host 'outer'; continue }; if ($true) { trap { Write-Host 'inner'; continue }; "
    "throw 'e'; Write-Host 'tail' }; Write-Host 'next'",
    "trap { Write-Host 'outer'; continue }; if ($true) { "
    "trap [System.IO.IOException] { Write-Host 'inner'; continue }; "
    "throw 'e'; Write-Host 'tail' }; Write-Host 'next'",
    "function A { Write-Host 'a' }; function B { Write-Host 'b' }; Set-Alias x A; "
    "trap { Set-Alias x B; continue }; throw 'e'; x",
    "function A { Write-Host 'a' }; function B { Write-Host 'b' }; Set-Alias x A; "
    "trap { Set-Alias x B -Scope 1; continue }; throw 'e'; x",
    "$ErrorActionPreference = 'Stop'; trap { continue }; "
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; c 'hi'",
    "$ErrorActionPreference = 'Stop'; trap { continue }; "
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; Write-Output 'hi'",
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; c 'hi'",
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; Write-Output 'hi'",
    "trap { Write-Host 'e'; continue }; [int]'a'; Set-Alias c Write-Output; c 'hi'",
    "trap { Write-Host 'e'; continue }; [int]'a'; Set-Alias c Write-Output; Write-Output 'hi'",
    "trap { continue }; 1/0; Write-Host 'after'",
    "trap { continue }; $x = \"$(1/0)$(Set-Alias zzq Write-Output)\"; zzq 'hi'",
    "trap { break }; [int]'a'; Write-Host 'after'",
    "trap { }; [int]'a'; Write-Host 'after'",
    "Get-Item nope -ErrorAction Stop; Write-Host 'after'",
    "trap { continue }; Get-Item nope -ErrorAction Stop; Write-Host 'after'",
    "Get-Item nope -ErrorAc Stop; Write-Host 'after'",
    "Get-Item nope -ErrorAction:Stop; Write-Host 'after'",
    "Get-Item nope -ErrorAction 1; Write-Host 'after'",
    "Get-Item nope -ErrorAction Continue; Write-Host 'after'",
    "$ErrorActionPreference = 'Stop'; [int]'a'; Write-Host 'after'",
    "Get-Item nope -e Stop; Write-Host 'after'",
    "Get-Item nope -errora Stop; Write-Host 'after'",
    "Get-Item nope -ErrorAction S; Write-Host 'after'",
    "& { trap { break }; [int]'a' }; Write-Host 'after'",
    "trap { continue }; & { trap { break }; [int]'a' }; Write-Host 'after'",
    "trap { continue }; iex 'throw 1'; Write-Host 'after'",
    "trap { continue }; $s = { throw 'x' }; [int]'a'; Write-Host 'after'",
    "New-Variable ErrorActionPreference Stop -Force; trap { continue }; [int]'a'; "
    "Write-Host 'after'",
    "$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'; trap { continue }; Get-Item nope; "
    "Write-Host 'after'",
    "function Raise { throw 'e' }; function Wrap { trap { continue }; Raise; Write-Host 'in' }; "
    "Wrap; Write-Host 'after'",
    "throw 'e'; Write-Host 'after'",
    "$x = $(trap { continue }; [int]'a'; 'in'); Write-Host $x",
    "$(trap { continue }); [int]'a'; Write-Host 'after'",
    "trap { continue }; $x = $([int]'a'; 'in'); Write-Host $x",
    "$x = @(trap { continue }; [int]'a'; 'in'); Write-Host $x",
    "$x = 'a'; function f { Write-Host $x }; f; $x = 'c'",
    "$v = 'a'; & { Write-Host $v }; $v = 'c'",
    "$x = 'a'; & { Write-Host $script:x }; $x = 'b'",
    "$x = 'a'; function f { Write-Host $script:x }; f; $x = 'b'",
    "$x = 'a'; $sb = { Write-Host $x }; & $sb; $x = 'c'",
    "$x = 'a'; $sb = { Write-Host $x }; $x = 'c'; & $sb",
    "$x = 'a'; $sb = { Write-Host $x }; $sb.Invoke(); $x = 'c'",
    "$x = 'a'; Invoke-Command -ScriptBlock { Write-Host $x }; $x = 'c'",
    "$y = 'a'; 'b' | Invoke-Command -ScriptBlock { Set-Variable y }; Write-Host $y",
    "$null = Set-Alias -P zzq Write-Output; zzq 'x'",
    "$x = 'a'; 1..2 | ForEach-Object { Write-Host $x }; $x = 'c'",
    "$x = 'a'; $ExecutionContext.InvokeCommand.InvokeScript('Write-Host $x'); $x = 'c'",
    "$x = 'a'; $c = 'Write-Host $x'; function f { iex $c }; f; $x = 'c'",
    "$script:y = 'b'; Write-Output $script:y",
    "$global:y = 'b'; Write-Output $global:y",
    "$s = 'x'; Write-Output $script:s",
    "$script:s = 'x'; Write-Output $s",
    '$n = 1; $n += 2; Write-Output $n',
    "$s = 'a'; $s += 'b'; $s += 'c'; Write-Output $s",
    '$n = 1; $n++; Write-Output $n',
    '$n = 5; $n -= 2; Write-Output $n',
    "$c = 'Write-Out'; $c += 'put 5'; Invoke-Expression $c",
    "$x = 'a'; function f { Write-Host (Get-Variable x -ValueOnly) }; f; $x = 'c'",
    "$x = 'a'; Write-Host (Get-Variable x* | ForEach-Object Value); $x = 'c'",
    "$x = 'a'; Get-Variable x; $x = 'c'",
    "function f { Write-Host (Get-Content Variable:k) }; $k = 'x'; f",
    "$b = { Write-Host (Get-Content Variable:k) }; $k = 'x'; & $b",
    "function f { Write-Host $ExecutionContext.SessionState.PSVariable.GetValue('k') }; "
    "$k = 'x'; $k = 'y'; f",
    "trap { continue }; function f { Write-Host $ExecutionContext.SessionState.PSVariable.GetValue('y') }; "
    "$x = $([int]'a'; $y = 5); f",
    "function f { Write-Host $ExecutionContext.SessionState.PSVariable.GetValue('y') }; "
    "$x = $([int]'a'; $y = 5); f",
    "trap { continue }; if (-not $Host) { Write-Host $y }; $x = $([int]'a'; $y = 5); "
    "if ((Get-Variable).Name -contains 'y') { Write-Host 'set' } else { Write-Host 'unset' }",
    "if (-not $Host) { Write-Host $y }; $x = $([int]'a'; $y = 5); "
    "if ((Get-Variable).Name -contains 'y') { Write-Host 'set' } else { Write-Host 'unset' }",
    "$env:k = 'x'; Write-Host (Test-Path Env:k)",
    "$k = 'x'; Write-Host (Test-Path Variable:k)",
    "$k = 'x'; Clear-Content Variable:k; Write-Host \"[$k]\"",
    "$env:k = 'x'; Clear-Content Env:k; Write-Host \"[$env:k]\"",
    "Resolve-Path Variable:ErrorActionPreference | Set-Item -Value SilentlyContinue; throw 'x'; "
    "Write-Host 'after'",
    "$k = 'x'; Write-Host $ExecutionContext.InvokeCommand.ExpandString('$k')",
    '$v = 41; & { $v++; Write-Host $v }; Write-Host $v',
    "$i = 0; $null = [int]::TryParse('42', [ref]$script:i); Write-Host $i",
    "$env:z = '7'; $ok = [int]::TryParse('42', [ref]$env:z); Write-Host $env:z",
    '% { Write-Host 1 }',
    "$x = 'a'; $c = '$script:x = \"b\"'; function f { iex $c }; f; Write-Host $x",
    "$x = 'a'; &('i' + 'ex') '$x = \"b\"'; Write-Host $x",
    "& { $env:z = 'set' }; Write-Host $env:z",
    "$n = 'script:q'; function g($p = (Set-Variable $n 'v')) { }; g; Write-Host $q",

    #: What a scriptblock created from a string is asked to preserve the behaviour of. A created
    #: block reads the scope that runs it and cannot assign its locals — where the same text run
    #: through `Invoke-Expression`, or through a dot, can — so each row makes one of those three
    #: facts happen and prints what survives of the caller's variable. The tail each row carries is
    #: what the tool rewrites, which is what puts the row in the differential at all.
    "$v = 'a'; & ([ScriptBlock]::Create('$v + \"b\"')); Write-Output (1 + 1)",
    "$v = 'a'; & ([ScriptBlock]::Create('$v = \"b\"')); Write-Output $v; Write-Output (1 + 1)",
    "$v = 'a'; . ([ScriptBlock]::Create('$v = \"b\"')); Write-Output $v; Write-Output (1 + 1)",

    #: What a failing line written as the argument of `Write-Host` does, which is how the host-free
    #: tests keep one that a bare line nothing notices would not be: a terminating error raised in
    #: the argument ends the script and a `trap` takes it, a non-terminating one is reported and the
    #: next line runs either way, and a failing command piped into `Write-Host` leaves `$?` false,
    #: where the same command as its argument would leave it true. Each row carries a tail the tool
    #: rewrites.
    "trap { continue }; Write-Host (Get-Item nope -ErrorAction Stop); Write-Host 'after'; "
    "Write-Output (1 + 1)",
    "Write-Host (Get-Item nope -ErrorAction Stop); Write-Host 'after'; Write-Output (1 + 1)",
    "trap { continue }; Write-Host (Get-Item nope -ErrorAction Continue); Write-Host 'after'; "
    "Write-Output (1 + 1)",
    "Write-Host (Get-Item nope -ErrorAction Continue); Write-Host 'after'; Write-Output (1 + 1)",
    "$ErrorActionPreference = 'Stop'; Write-Host (Get-Item nope); Write-Host 'after'; "
    "Write-Output (1 + 1)",
    "$ErrorActionPreference = 'Stop'; Write-Host ([int]'a'); Write-Host 'after'; Write-Output (1 + 1)",
    'Get-Item nope -ErrorAction SilentlyContinue | Write-Host; Write-Host $?; Write-Output (1 + 1)',

    #: What a payload can change about a cast that runs after it: the type an accelerator names, and
    #: the converter a conversion to a type calls.
    CAST_AFTER_A_REPOINTED_ACCELERATOR,
    CAST_TO_AN_ACCELERATOR_A_PAYLOAD_ADDED,
    CAST_OF_A_CONSTANT_AFTER_A_PLANTED_CONVERTER,
    CAST_OF_A_VALUE_AFTER_A_PLANTED_CONVERTER,

    #: Which character a doubled quote of either class stands for inside a string, whether a
    #: backtick escapes a typographic quote, and which backtick escapes 5.1 knows.
    "$s = 'a’’b'; Write-Output $s",
    "$s = 'a’'b'; Write-Output $s",
    '$s = "a””b"; Write-Output $s',
    '$s = "a`“b"; Write-Output $s',
    '$s = "`e"; Write-Output ($s -eq \'e\')',
    '$s = "`u{41}"; Write-Output $s',
    "$s = 'a‘‘b‚‚c‛‛d'; Write-Output $s",
    '$s = "a““b„„c"; Write-Output $s',
    "$s = '\x1bx'; Write-Output ([int]$s[0])",
    "W'rite-Outpu't 'x'",
    "Write-Outp`ut 'x'",
)


#: Every alias the engine defines without a module, one name per line: the names a listing without
#: a name leaves out, and the ones no module folder on the machine can list twice.
MODULELESS_ALIAS_LISTING = "Get-Command * -CommandType Alias | Where-Object { -not $_.Source } | ForEach-Object Name"

#: What the host's own command tables hold, which is the premise the tables in
#: `refinery.lib.scripts.ps1.data` encode. Those were captured once and have been edited by hand
#: since; a name added to the alias table that 5.1 does not bind as an alias inverts the resolution
#: precedence for it, because nothing in ordinary name lookup beats an alias.
#:
#: This is the one place a script is asked about the machine on purpose. The rest of the corpus is
#: written to be independent of it; these read the state of a Windows PowerShell 5.1 installation,
#: which is the oracle's whole subject, and the ledger they feed is a claim about 5.1 rather than
#: about the box that ran it. Nothing here writes anything outside the host process: `Get-Alias` and
#: `Get-Command` read, the rows that write the command table write the session of the process that
#: is discarded once the row has run, and the one entry that loads a module loads one that ships with
#: the host, which is the same thing every `Get-Alias` capture does implicitly and the reason the CIM
#: block in `data` exists. A row whose answer depends on what this machine installed beside 5.1 — a
#: program on `PATH`, a module folder of another PowerShell — is not one of these.
#:
#: Each name is asked beside a control, because "the host does not bind this" and "the measurement
#: found nothing" are the same transcript otherwise: `iex` against the disputed aliases, and
#: `Get-Item` against the commands the disputed entries name.
TABLES: tuple[str, ...] = (
    'Get-Alias iex',
    'Get-Alias item',
    'Get-Alias member',
    'Get-Alias variable',
    'Get-Alias childitem',
    'Get-Alias gerr',
    'Get-Alias fhx',
    'Get-Command Get-Item',
    'Get-Command Get-Member',
    'Get-Command Get-Variable',
    'Get-Command Get-ChildItem',
    'Get-Command Get-Error',
    'Get-Command Format-Hex',
    '(Get-Command help).CommandType',
    '(Get-Command gcim -ErrorAction SilentlyContinue).CommandType',
    #: What a name lookup over the table returns, which the listing folds replace with the one name
    #: the session lists. A lookup also reaches the applications on `PATH`, which no vocabulary
    #: lists: `where` is an alias every host binds and `where.exe` an application every Windows
    #: ships, so the `where` rows ask which of the two a plain name and a pattern find.
    '(Get-Command ???t?).Name',
    "(Get-Command 'wr?te').Name",
    '(Get-Command WRITE).Name',
    '(Get-Command Get-Item).Name',
    "(Get-Command 'Get-Ite?').Name",
    "(Get-Command 'mor?').Name",
    "(Get-Command 'mkdi?').Name",
    "(Get-Command 'a?').Name",
    "(Get-Command 'hel?*').Name",
    "(Get-Command '[!x]rite').Name",
    "(Get-Command 'wr[i]te').Name",
    "(Get-Command 'w`rite').Name",
    "(Get-Command -Name 'wr?te').Name",
    "(Get-Command -Name 'wr?te' -CommandType Alias).Name",
    "(Get-Command -N 'wr?te').Name",
    "(Get-Command -Na 'wr?te').Name",
    '(Get-Command where).Name',
    "(Get-Command 'wh?re').Name",
    "(Get-Command 'wh?re.exe').Name",
    "Get-Command 'New-Object'",
    "$c = Get-Command 'New-Object'; $c.CommandType",
    "('mkdir' | Get-Command).Name",
    "& (gcm 'write') 'a'",
    "& (gcm 'wr?te') 'a'",
    "& (gcm 'zzq')",
    "& 'zzq'",
    #: Which names raise when a lookup finds nothing: a literal and a malformed pattern do, a
    #: well-formed pattern does not, whatever it matches.
    "$Null = (Get-Command 'zz]x').Name",
    "$Null = (Get-Command 'zz[q]x').Name",
    "$Null = (Get-Command 'wr`?te').Name",
    "$Null = (Get-Command '[zz').Name",
    "$Null = Get-Command 'zzq*'",
    #: The listing without a name, narrowed by a filter on the name: it never holds the aliases no
    #: module defines, and it hands the narrowed command on as the object a name lookup returns.
    "(Get-Command | Where-Object { $_.Name -ilike 'wr?te' }).Name",
    "(Get-Command | Where-Object { $_.Name -ilike '*w-*ct' }).Name",
    "(Get-Command | Where-Object { $_.Name -clike 'new-o*' }).Name",
    "(Get-Command | Where-Object { $_.Name -clike 'New-O*' }).Name",
    "(Get-Command | Where-Object { $_.Name -like 'mkdi?' }).Name",
    "Write-Output (Get-Command | Where-Object { $_.Name -ilike 'A?' }).Name",
    "(Get-Command | Where-Object { $_.Name -eq 'iex' }).Name",
    "(Get-Command | Where-Object { $_.Name -eq 'gcim' }).Name",
    "$c = Get-Command | Where-Object { $_.Name -ilike '*w-*ct' }; $c.CommandType",
    "(Get-Command set-* | Where-Object { $_.Name -ilike 'g*t-item' }).Name",
    "('set-*' | Get-Command | Where-Object { $_.Name -ilike 'g*t-item' }).Name",
    "('wrnte' | Get-Command | Where-Object { $_.Name -ilike 'mkdi?' }).Name",
    MODULELESS_ALIAS_LISTING,
    #: The lookups of the engine's command intrinsics: which take a pattern, which a literal, which
    #: list cmdlets alone, and what each hands back where its value is kept rather than run.
    "$ExecutionContext.InvokeCommand.GetCommandName('wr?te', $true, $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('???t?', $true, $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('a?', $true, $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $false)",
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $false, $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', '0', $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', 0, $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('New-Object', $false, $true)",
    "$ExecutionContext.InvokeCommand.GetCommandName('New-Object', $true, $true)",
    "$ExecutionContext.SessionState.InvokeCommand.GetCommandName('*w-*ct', $true, $true)",
    "$ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')",
    "$ExecutionContext.InvokeCommand.GetCmdlets.Invoke('*w-*ct')",
    "$ExecutionContext.InvokeCommand.GetCmdlet('New-Object')",
    "$ExecutionContext.InvokeCommand.GetCmdlet('New-Obj*')",
    "$ExecutionContext.InvokeCommand.GetCommand('*w-*ct', 'Cmdlet')",
    "$ExecutionContext.InvokeCommand.GetCommand('*w-*ct', 'All')",
    "$ExecutionContext.InvokeCommand.GetCommand('New-Object', 'Cmdlet')",
    "$ExecutionContext.InvokeCommand.GetCommand('write', 'Cmdlet')",
    "$ExecutionContext.InvokeCommand.GetCommand('write', 'All')",
    "$c = $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct'); $c.CommandType",
    "$c = $ExecutionContext.InvokeCommand.GetCmdlet('New-Object'); $c.CommandType",
    "$c = $ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true); $c.GetType().Name",
    "Write-Output $ExecutionContext.InvokeCommand.GetCmdlet('New-Object').Name",
    "Write-Output $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct').Name",
    "& ($ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')) Net.WebClient | ForEach-Object { $_.GetType().Name }",
    ". ($ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')) Net.WebClient | ForEach-Object { $_.GetType().Name }",
    "& ($ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)) Net.WebClient "
    "| ForEach-Object { $_.GetType().Name }",
    "$ExecutionContext.InvokeCommand.GetCmdlet($ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true))",
    "& ($ExecutionContext.InvokeCommand.GetCmdlet($ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', 1, 1))) "
    "Net.WebClient | ForEach-Object { $_.GetType().Name }",
    "function New-Objectx {}; $ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)",
    "function New-Objectx {}; $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')",
    "function zzNew-Object {}; $ExecutionContext.InvokeCommand.GetCommandName('*w-*ct', $true, $true)",
    "function zzNew-Object {}; $ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct')",
    #: The same lookups after the script writes the command table, by every spelling a listing fold
    #: has to see. Each definition, drive and location lives in the host process and is discarded
    #: with it, which is the standing a `$x` assignment has; every name written is a coined one.
    'function wrnte {}; (Get-Command ???t?).Name',
    "function wrnte {}; Write-Output (Get-Command 'wrn`te').Name",
    'Set-Alias wrnte Get-Date; (Get-Command ???t?).Name',
    "function Get-Command {}; (gcm 'wr?te').Name",
    "function Get-Command { 'x' }; & (gcm 'write') 'a'",
    'function gcm {}; (gcm ???t?).Name',
    "class C {}; (Get-Command 'wr?te').Name",
    "$p = 'function:' + 'wrnte'; Set-Item $p { 1 }; (Get-Command ???t?).Name",
    "Set-Item -Path function:wrnte -Value { 1 }; Write-Output (Get-Command ???t?).Name",
    "Set-Item function:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name",
    "New-Item -Path function: -Name wrnte -Value { 1 } | Out-Null; Write-Output (Get-Command ???t?).Name",
    "$a = @('functi','on:wr','nte'); $p = $a -join ''; Set-Content $p { 1 }; Write-Output (Get-Command ???t?).Name",
    "function wrnte {}; $a = @('functi','on:wr','nte'); $p = $a -join ''; Clear-Content $p; "
    "Write-Output (Get-Command ???t?).Name",
    "$a = @('ali','as:wr','nte'); $p = $a -join ''; Set-Content $p 'Get-Date'; Write-Output (Get-Command ???t?).Name",
    "'function:wrnte' | New-Item -Value { 1 } | Out-Null; Write-Output (Get-Command ???t?).Name",
    "$a = @('functi','on:wr','nte'); $p = $a -join ''; $p | Set-Item -Value { 1 }; Write-Output (Get-Command ???t?).Name",
    "function x {}; $a = @('functi','on:x'); $p = $a -join ''; Get-Item $p | Rename-Item -NewName wrnte; "
    "Write-Output (Get-Command ???t?).Name",
    "$x = Get-Item function:more; Write-Output (Get-Command ???t?).Name",
    "$a = @('wr','nte'); New-Alias -Name ($a -join '') -Value Get-Date; Write-Output (Get-Command ???t?).Name",
    "New-PSDrive Q Function '' | Out-Null; Set-Item Q:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name",
    "New-PSDrive -Name Q -PSProvider Function -Root '' | Out-Null; Set-Item Q:\\wrnte { 1 }; "
    "Write-Output (Get-Command ???t?).Name",
    "New-PSDrive -Name Q -PSProvider Alias -Root '' | Out-Null; Set-Item Q:\\wrnte Get-Date; "
    "Write-Output (Get-Command ???t?).Name",
    "New-PSDrive -Name Q -PSProvider Microsoft.PowerShell.Core\\Function -Root '' | Out-Null; "
    "Set-Item Q:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name",
    "$ExecutionContext.SessionState.Drive.New((New-Object Management.Automation.PSDriveInfo('Q', "
    "$ExecutionContext.SessionState.Provider.GetOne('Function'), '', '', $null)), 'global') | Out-Null; "
    "Set-Item Q:\\wrnte { 1 }; Write-Output (Get-Command ???t?).Name",
    "Set-Location function:; Set-Item wrnte { 1 }; Set-Location C:\\; Write-Output (Get-Command ???t?).Name",
    "$a = @('func','tion:'); Set-Location ($a -join ''); Set-Item wrnte { 1 }; Set-Location C:\\; "
    "Write-Output (Get-Command ???t?).Name",
    "$a = @('func','tion:'); Push-Location ($a -join ''); Set-Item wrnte { 1 }; Pop-Location; "
    "Write-Output (Get-Command ???t?).Name",
    "$a = @('func','tion:'); $ExecutionContext.SessionState.Path.SetLocation($a -join '') | Out-Null; "
    "Set-Item wrnte { 1 }; Set-Location C:\\; Write-Output (Get-Command ???t?).Name",
    "$ExecutionContext.InvokeProvider.Item.New('function:', 'wrnte', 'Function', { 1 }) | Out-Null; "
    "Write-Output (Get-Command ???t?).Name",
    "$ExecutionContext.SessionState.InvokeProvider.Item.Set('function:wrnte', { 1 }); Write-Output (Get-Command ???t?).Name",
    "$s = $ExecutionContext.SessionState; $s.InvokeProvider.Item.Set('function:wrnte', { 1 }); "
    "Write-Output (Get-Command ???t?).Name",
    "$ExecutionContext.SessionState.PSVariable.Set('function:wrnte', { 1 }); Write-Output (Get-Command ???t?).Name",
    "$a = @('function:wr','nte'); $ExecutionContext.SessionState.PSVariable.Set(($a -join ''), { 1 }); "
    "Write-Output (Get-Command ???t?).Name",
    "Set-Variable -Name 'function:wrnte' -Value { 1 }; Write-Output (Get-Command ???t?).Name",
    "[runspace]::DefaultRunspace.SessionStateProxy.SetVariable('function:wrnte', { 1 }); Write-Output (Get-Command ???t?).Name",
    "$ExecutionContext.InvokeProvider.Item.Set('function:Get-Command', { 'x' }); Write-Output (Get-Command 'write').Name",
    #: What the member listings hold in each view a fold reads: the instance and static listings of
    #: `Get-Member`, the listing by kind, and the two `psobject` collections, over types the values
    #: layer can name.
    "([string] | Get-Member -Static | Where-Object { $_.Name -ilike 'Conc?t' }).Name",
    "Write-Output ([string] | Get-Member -Static | Where-Object { $_.Name -ilike 'Emp*' }).Name",
    "Write-Output ([string] | Get-Member -Static | Where-Object { $_.Name -ilike 'ne?' }).Name",
    "Write-Output ([string] | Get-Member -Static -MemberType Method | Where-Object { $_.Name -ilike 'Conc?t' }).Name",
    "Write-Output ([datetime] | Get-Member -Static | Where-Object { $_.Name -ilike 'MaxV*' }).Name",
    "([string] | Get-Member | Where-Object { $_.Name -ilike 'GetMeth*s' }).Name",
    "([string].psobject.Methods | Where-Object { $_.Name -ilike 'GetMeth*s' }).Name",
    "([string].psobject.Properties | Where-Object { $_.Name -ilike 'FullN*' }).Name",
    "('abc' | Get-Member | Where-Object { $_.Name -ilike 'Conc?t' }).Name",
    "('abc' | Get-Member | Where-Object { $_.Name -ilike 'ToUpperI*' }).Name",
    "Write-Output ('abc' | Get-Member | Where-Object { $_.Name -ilike 'Char*' }).Name",
    "('abc' | Get-Member -Static | Where-Object { $_.Name -ilike 'Conc?t' }).Name",
    "Write-Output ('abc' | Get-Member -Static:$false | Where-Object { $_.Name -ilike 'Conc?t' }).Name",
    "Write-Output (Get-Member -I 'abc' -S | Where-Object { $_.Name -ilike 'Conc?t' }).Name",
    "('abc' | Get-Member -MemberType Property | Where-Object { $_.Name -ilike 'Clo?e' }).Name",
    "Write-Output ('abc' | Get-Member -MemberType Property | Where-Object { $_.Name -ilike 'Ch*' }).Name",
    "Write-Output ('abc' | Get-Member -MemberType Method | Where-Object { $_.Name -ilike 'Clo?e' }).Name",
    "Write-Output ('abc' | Get-Member -M Method | Where-Object { $_.Name -ilike 'Clo?e' }).Name",
    "Write-Output ('abc' | Get-Member -Type Method | Where-Object { $_.Name -ilike 'Clo?e' }).Name",
    "Write-Output ('abc' | Get-Member -MemberType Methods | Where-Object { $_.Name -ilike 'Clo?e' }).Name",
    "Write-Output ('abc' | Get-Member -MemberType 'Method, Property' | Where-Object { $_.Name -ilike 'Clo?e' }).Name",
    "Write-Output ('abc' | Get-Member -View Base | Where-Object { $_.Name -ilike 'Clo?e' }).Name",
    "('abc' | Get-Member -Force | Where-Object { $_.Name -ilike 'get_Len*' }).Name",
    "('abc'.psobject.Methods | Where-Object { $_.Name -ilike 'Conc?t' }).Name",
    "Write-Output ('abc'.psobject.Methods | Where-Object { $_.Name -ilike 'get_Len*' }).Name",
    "('abc'.psobject.Properties | Where-Object { $_.Name -ilike 'Len*' }).Name",
    "Write-Output ('abc'.psobject.Properties | Where-Object { $_.Name -ilike 'Ch*' }).Name",
    "Write-Output (@{a = 1}.psobject.Properties | Where-Object { $_.Name -ilike 'Ite?' }).Name",
    "(@('abc') | Get-Member | Where-Object { $_.Name -ilike 'Ran?' }).Name",
    "$a = @('abc'); ($a | Get-Member | Where-Object { $_.Name -ilike 'Ran?' }).Name",
    "$w = New-Object Net.WebClient; ($w | Get-Member | Where-Object { $_.Name -ilike 'Downl*g' }).Name",
    "$w = New-Object Net.WebClient; ($w | Get-Member -MemberType Method | Where-Object { $_.Name -ilike 'Downl*g' }).Name",
    "$w = New-Object Net.WebClient; ($w.psobject.Methods | Where-Object { $_.Name -ilike 'Downl*g' }).Name",
    "$w = New-Object Net.WebClient; Write-Output ($w | Get-Member | Where-Object { $_.Name -ilike 'Dispos*' }).Name",
    "$w = New-Object Net.WebClient; Write-Output ($w.psobject.Methods | Where-Object { $_.Name -ilike '*Dispos*' }).Name",
    "Write-Output (Get-Date | Get-Member | Where-Object { $_.Name -ilike 'Dat*' }).Name",
    "Write-Output ((Get-Date).psobject.Properties | Where-Object { $_.Name -ilike 'Dat*' }).Name",
    "Write-Output (Get-Date | Get-Member -MemberType Property | Where-Object { $_.Name -ilike 'DateT*' }).Name",
    "Write-Output (Get-Date | Get-Member -MemberType ScriptProperty | Where-Object { $_.Name -ilike 'DateT*' }).Name",
    "Write-Output ((Get-Date).psobject.Properties | Where-Object { $_.Name -ilike 'DateT*' }).Name",
    "Write-Output (Get-Date | Get-Member -MemberType Method | Where-Object { $_.Name -ilike 'get_Da?' }).Name",
    "Write-Output ([datetime]::Now | Get-Member | Where-Object { $_.Name -ilike 'Displ*' }).Name",
    "Write-Output ([datetime]::Now | Get-Member -MemberType ScriptProperty | Where-Object { $_.Name -ilike 'DateT*' }).Name",
    #: What the variable table holds where a listing reads it: the names of the session in the case
    #: the session spells them, the names the script writes, and the names the engine creates only
    #: once something in the run needs them.
    "(Get-Variable '*mdr*').Name",
    "Write-Output (Get-Variable 'PSHo*').Name",
    "Write-Output (Get-Variable 'Shel*').Name",
    "Write-Output (Get-Variable 'tru?').Name",
    "Write-Output (Get-Variable 'Thi?').Name",
    "Write-Output (Get-Variable 'Matc*').Name",
    "'a' -match 'a' | Out-Null; Write-Output (Get-Variable 'Matc*').Name",
    "foreach ($i in 1) { Write-Output (Get-Variable 'fore*').Name }",
    "1 | ForEach-Object { Write-Output (Get-Variable 'PSIt*').Name }",
    "Write-Output (Get-Variable 'LASTE*').Name",
    "Write-Output (Get-Variable 'OF?').Name",
    "Write-Output (Get-Item 'Variable:Matc*').Value",
    "Write-Output (Get-Item 'Variable:ForE*').Value",
    "Write-Output (Get-Variable 'E*t' -ValueOnly).GetType().Name",
    "$Et = 5; Write-Output (Get-Variable 'E*t').Name",
    "Write-Output (Get-Item 'Variable:E*t').Value.GetType().Name; $Et = 5",
    "function f { $Et = 5 }; f; Write-Output (Get-Item 'Variable:E*t').Value.GetType().Name",
    "$j = Register-EngineEvent -SourceIdentifier zzq -Action { (Get-Variable 'E*t').Name }; "
    "New-Event -SourceIdentifier zzq | Out-Null; Start-Sleep -Milliseconds 500; Receive-Job $j",
    "Write-Output (Get-Item 'Variable:HOME').Value.GetType().Name",
    "Write-Output (Get-Item 'Variable:zzq').Value",
    'Write-Output (Get-Variable zzq -ValueOnly)',
    'function f { Write-Output (Get-Variable zzq -ValueOnly) }; $zzq = 1; f',
    '$x = 1; Write-Output (Get-Variable x -Exclude x).Value',
    "$x = 1; Write-Output (Get-Item 'Variable:x' -Include y).Value",
    "$x = 1; Write-Output (Get-Variable -Name x -ErrorAction 'Stop').Value",
    #: Which spellings of a parameter and how many free arguments the binder takes, against which it
    #: rejects before the command runs at all.
    "$x = 1; Write-Output (Get-Variable x -Verbose).GetType().Name",
    "$x = 1; Write-Output (Get-Variable x -ValueOnly:$false).GetType().Name",
    'Set-Variable x -V 5; Write-Output $x',
    'Set-Variable -N x -Va 5; Write-Output $x',
    "$x = 1; Write-Output (Get-Item -P 'Variable:x').Value",
    "Set-Item -P 'Variable:x' 5; Write-Output $x",
    '$x = 1; Write-Output (Get-Variable -N x).Value',
    "$x = 1; Write-Output (gi -Pa 'Variable:x').Value",
    '$x = 1; Write-Output (Get-Variable x -S 0).Value',
    '$x = 1; Write-Output (Get-Variable x -Bogus).Value',
    '$x = 1; Write-Output (Get-Variable x zzq -ValueOnly)',
    "Set-Item Variable:x 'a' 'b'; Write-Output $x",
    "Set-Variable x 'a' 'b'; Write-Output $x",
    "Write-Host 'a' 'b' -Separator '-'",
    "Write-Output 'a' 'b'",
    "Get-Date -- -Format | Out-Null; Write-Output 'after'",
    'function f { param([Parameter()]$a) }; f -b 1',
    'function f { param($a) }; f -b 1',
)


#: What a value's type is and what an operation produces, measured rather than assumed. The unit
#: had no place to keep a type — a Char and a one-character String were the same object to it — so
#: every belief about one was written by us, which is the condition these exist to end.
#:
#: Two witnesses per entry, because one is not enough to see the question. `Write-Output (,$t)`
#: names the container and `Write-Output $t` unrolls it, so that the transcript's own type column
#: names first the whole and then each element: an `Object[]` of Char and an `Object[]` of String
#: render alike and differ only in the second witness, and an arithmetic answer is wrong in its
#: value rather than in its type. `Write-Host` cannot be used for either — it writes an information
#: record carrying `MessageData`, which is the rendered text with the type gone.
#:
#: The container witness is `(,$t)` rather than `$t.GetType().FullName` because a witness has to
#: survive the rewriting it is there to measure. `Write-Output` unrolls one level, the comma adds
#: one back, and what reaches the transcript is `$t` itself with its type stamped on it — the same
#: name `GetType().FullName` would have printed, obtained without asking `$t` for a member. That
#: matters twice over: 5.1 refuses to parse a numeric literal standing as a receiver, so a folded
#: row asking `GetType` reports a parse error and says nothing about its own subject; and `$null`
#: has no `GetType` at all, so a row whose value is null used to have to settle for `$null -eq`.
#:
#: Where a question is whether one spelling behaves like another, the entry prints both and the
#: comparison is between its own two lines rather than against a remembered answer: that is what
#: settles where a Char may be written as a String, which the folder does everywhere today and which
#: 5.1 permits only in some places.
#:
#: Assignment is what the value passes through rather than an extra step: `$t = <expression>` is the
#: shape the defects are about, it evaluates the expression once, and PowerShell does not unwrap a
#: one-element collection on the way.
#:
#: A comparison is asked in both orders, because the operand on the left settles what kind of
#: comparison happens: `'10' -lt 9` orders two texts and `10 -lt '9'` two numbers, so a row that
#: measured only one of the two would say nothing about the rule. An absent operand is asked against
#: the value it would convert to on the other side — a zero, an empty text, a `$false` — since those
#: are the three the presence rule and a conversion disagree about, and against nothing else the two
#: answer alike.
#:
#: A `System.Decimal` is asked at the extremes of its range, which is where Python's own arithmetic
#: stops agreeing with .NET's: the type is a 96 bit coefficient with a scale of at most 28 and
#: Python rounds every result to `decimal.getcontext().prec`, 28 by default. So each row is a
#: magnitude or a scale that context cannot hold, and one either side of the largest value the type
#: reaches, which is where an arithmetic overflow starts.
TYPES: tuple[str, ...] = (
    "$t = @('a', 'b') | ForEach-Object { $_ }; Write-Output (,$t); Write-Output $t",
    "$t = @('a', 'b') | ForEach-Object { $_ }; Write-Output ($t -join '-')",
    "$t = @('a', 'b') | ForEach-Object { $_ }; foreach ($e in $t) { Write-Output $e }",
    '$t = 65, 66 | ForEach-Object { [char]$_ }; Write-Output (,$t)',
    '$t = 65, 66 | ForEach-Object { [char]$_ }; Write-Output $t.Count; Write-Output $t',
    "$t = 'a-b-c' -split '-' | ForEach-Object { $_ }; Write-Output (,$t)",
    '$t = [char]65; Write-Output (,$t); Write-Output $t',
    '$t = [char[]](72, 73); Write-Output (,$t); Write-Output $t',
    "Write-Output ([char[]](72, 73) -is [string]); Write-Output ('HI' -is [string])",
    "$t = 'ABC'[0]; Write-Output (,$t); Write-Output $t",
    "$t = [char[]]'ABC'; Write-Output (,$t); Write-Output $t.Count",
    '$t = [byte[]]@([char]80, [char]85); Write-Output (,$t); Write-Output $t',
    '$t = [byte[]](80, 300); Write-Output (,$t)',
    "$t = [byte[]]'AB'; Write-Output (,$t)",
    "$t = [byte[]]@('80', '85'); Write-Output (,$t); Write-Output $t",
    "$t = [byte[]]@('0x50'); Write-Output (,$t); Write-Output $t",
    '$t = [char[]]65; Write-Output (,$t); Write-Output $t',
    '$t = [byte[]][char[]](80, 85); Write-Output (,$t); Write-Output $t',
    '$t = [byte[]]72; Write-Output (,$t); Write-Output $t',
    '$t = [byte[]]$true; Write-Output (,$t); Write-Output $t',
    '$t = [byte[]]1.9; Write-Output (,$t)',
    '$t = [byte[]][char]65; Write-Output (,$t); Write-Output $t',
    '$t = [byte[]]$null; Write-Output (,$t); Write-Output $t',
    '$t = [char[]]$true; Write-Output (,$t); Write-Output $t',
    '$t = [char[]]1.9; Write-Output (,$t)',
    '$t = [char[]]$null; Write-Output (,$t); Write-Output $t',
    '$t = [char[]]1.5; Write-Output (,$t)',
    "$t = [byte[]]'80'; Write-Output (,$t)",
    "$t = [byte[]]'A'; Write-Output (,$t)",
    '$t = [byte[]]@($null); Write-Output (,$t); Write-Output $t',
    "$t = [byte[]]@('AB'); Write-Output (,$t)",
    '$t = [char[]][char]65; Write-Output (,$t); Write-Output $t',
    '$t = [byte[]][byte]65; Write-Output (,$t); Write-Output $t',
    "$t = 'ABC'.ToCharArray(); Write-Output (,$t); Write-Output $t.Count",
    "Write-Output ('x' -replace 'x', [char]65); Write-Output ('x' -replace 'x', 'A')",
    "Write-Output ([char]114 + [char]53); Write-Output ('r' + '5')",
    "Write-Output ([char]65 + 1); Write-Output ('A' + 1)",
    "Write-Output (1 + [char]65); Write-Output (1 + 'A')",
    'Write-Output (([char]65) * 3)',
    "Write-Output ('A' * 3)",
    "Write-Output (([char]65).ToString()); Write-Output (('A').ToString())",
    "Write-Output ('a,b' -split [char]44); Write-Output ('a,b' -split ',')",
    "Write-Output ('xyx'.Replace([char]120, [char]122)); Write-Output ('xyx'.Replace('x', 'z'))",
    "Write-Output ('{0}' -f [char]65); Write-Output ('{0}' -f 'A')",
    "Write-Output (([char]65, [char]66) -join ''); Write-Output (('A', 'B') -join '')",
    "Write-Output ([string][char]65); Write-Output ([string]'A')",
    '$c = [char]65; $s = \'A\'; Write-Output "$c"; Write-Output "$s"',
    "Write-Output ([char]65 -is [char]); Write-Output ('A' -is [char])",
    "Write-Output (([char]65).Length); Write-Output (('A').Length)",
    "Write-Output (([char]65).Count); Write-Output (('A').Count)",
    "Write-Output ([char]65 -eq 'A'); Write-Output ('A' -eq 'A')",
    '$c = [char]65; foreach ($e in $c) { Write-Output $e }',
    "$t = 'AB'.Count; Write-Output (,$t); Write-Output $t",
    '$t = (5).Count; Write-Output (,$t); Write-Output $t',
    '$t = (5).Length; Write-Output (,$t); Write-Output $t',
    "$t = 1 + 'AB'.Count; Write-Output (,$t); Write-Output $t",
    '$t = @(1, 2, 3).Rank; Write-Output (,$t); Write-Output $t',
    '$t = @(1, 2, 3).Count; Write-Output (,$t); Write-Output $t',
    '$t = @(1, 2, 3).Length; Write-Output (,$t); Write-Output $t',
    "$t = 'AB'.Length; Write-Output (,$t); Write-Output $t",
    'Write-Output ((5).PSTypeNames)',
    "Write-Output (('AB').PSTypeNames)",
    'Write-Output ((5).PSObject.GetType().FullName)',
    '$t = (5).Rank; Write-Output (,$t)',
    "$t = 'AB'.Zqnope; Write-Output (,$t)",
    '$t = (5).Zqnope; Write-Output (,$t)',
    '$t = $null.Count; Write-Output (,$t); Write-Output $t',
    '$f = New-Object IO.MemoryStream; Write-Output $f.Length.GetType().FullName',
    '$f = New-Object IO.MemoryStream; $f.Dispose(); Write-Output $f.Length',
    '$t = @(); Write-Output (,$t); Write-Output $t.Count',
    '$t = , 1; Write-Output (,$t); Write-Output $t.Count',
    '$t = 0xFF; Write-Output (,$t); Write-Output $t',
    '$s = 0xFF; $t = "$s"; Write-Output (,$t); Write-Output $t',
    '$t = 0x7FFFFFFF; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFFFFFFF; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFFFFFFF -bxor 0x5A; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFFFFFFFFFFFFFFF; Write-Output (,$t); Write-Output $t',
    '$t = 1kb; Write-Output (,$t); Write-Output $t',
    '$t = 1L; Write-Output (,$t); Write-Output $t',
    '$t = 10d; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFFFFFFF + 0; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFFFFFFFFFFFFFFF + 0; Write-Output (,$t); Write-Output $t',
    '$t = 1kb + 0; Write-Output (,$t); Write-Output $t',
    '$t = 1L + 0; Write-Output (,$t); Write-Output $t',
    '$t = 10d + 0; Write-Output (,$t); Write-Output $t',
    '$t = 2147483648; Write-Output (,$t); Write-Output $t',
    '$t = 1.5; Write-Output (,$t); Write-Output $t',
    '$t = -0.0; Write-Output (,$t); Write-Output $t',
    '$t = 1e3; Write-Output (,$t); Write-Output $t',
    '$t = 4gb; Write-Output (,$t); Write-Output $t',
    '$t = 1.5d; Write-Output (,$t); Write-Output $t',
    '$t = 10D; Write-Output (,$t); Write-Output $t',
    '$t = 1l; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFL; Write-Output (,$t); Write-Output $t',
    '$t = 0x100000000; Write-Output (,$t); Write-Output $t',
    '$t = 0x7FFFFFFFFFFFFFFF; Write-Output (,$t); Write-Output $t',
    '$t = 9223372036854775807; Write-Output (,$t); Write-Output $t',
    '$t = 9223372036854775808; Write-Output (,$t); Write-Output $t',
    '$t = 100000000000000000000000000000000; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFFFFFFFFFFFFFFFF; Write-Output (,$t); Write-Output $t',
    '$t = 007; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFFFFFFFL; Write-Output (,$t); Write-Output $t',
    '$t = 1lkb; Write-Output (,$t); Write-Output $t',
    '$t = 1dkb; Write-Output (,$t); Write-Output $t',
    '$t = 0x0000000000000001; Write-Output (,$t); Write-Output $t',
    '$t = -2147483649; Write-Output (,$t); Write-Output $t',
    '$t = 1.5L; Write-Output (,$t); Write-Output $t',
    '$t = 2.5L; Write-Output (,$t); Write-Output $t',
    '$t = -(2147483648); Write-Output (,$t); Write-Output $t',
    '$t = -(2147483647); Write-Output (,$t); Write-Output $t',
    '$t = - 2147483648; Write-Output (,$t); Write-Output $t',
    '$t = - 2147483647; Write-Output (,$t); Write-Output $t',
    '$t = 1.5kb; Write-Output (,$t); Write-Output $t',
    '$t = 0xFFkb; Write-Output (,$t); Write-Output $t',
    '$t = 10 - $null; Write-Output (,$t); Write-Output $t',
    '$t = $null + 5; Write-Output (,$t); Write-Output $t',
    '$t = $null - 5; Write-Output (,$t); Write-Output $t',
    '$t = 10 - $null + 3; Write-Output (,$t); Write-Output $t',
    '$t = $null -band 1; Write-Output (,$t); Write-Output $t',
    '$a = $null; $b = 5; $t = $a * $b; Write-Output (,$t)',
    '$a = $null; $t = $a * 5; Write-Output (,$t)',
    '$t = $null * 1; Write-Output (,$t)',
    '$t = 1_0; Write-Output (,$t); Write-Output $t',
    '$t = 2147483647 + 1; Write-Output (,$t); Write-Output $t',
    '$t = 512MB * 512MB; Write-Output (,$t); Write-Output $t',
    '$t = 9223372036854775807 + 2; Write-Output (,$t); Write-Output $t',
    '$t = [decimal]::MaxValue + 1; Write-Output (,$t); Write-Output $t',
    '$t = 100000000000000d * 100000000000000d; Write-Output (,$t); Write-Output $t',
    '$t = 10000000000000000000000000000d; Write-Output (,$t); Write-Output $t',
    '$t = 1E+28d; Write-Output (,$t); Write-Output $t',
    '$t = 0.50000000000000000000000000000d; Write-Output (,$t); Write-Output $t',
    '$t = 0.50000000000000000000000000001d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950335.00d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950336d; Write-Output (,$t); Write-Output $t',
    '$t = 9.9999999999999999999999999999d; Write-Output (,$t); Write-Output $t',
    '$t = 1d / 0.1d; Write-Output (,$t); Write-Output $t',
    '$a = 1.0000000000000000000000000000d; $t = $a * $a; Write-Output (,$t); Write-Output $t',
    "$t = 12 + '0xabc'; Write-Output (,$t); Write-Output $t",
    "$t = 16 + 'file'; Write-Output (,$t); Write-Output $t",
    "$t = 5 + '5'; Write-Output (,$t); Write-Output $t",
    "$t = '5' + 5; Write-Output (,$t); Write-Output $t",
    "$t = [int]'0x10'; Write-Output (,$t); Write-Output $t",
    '$t = -2147483647 - 1; Write-Output (,$t); Write-Output $t',
    '$t = -2147483648; Write-Output (,$t); Write-Output $t',
    '$t = [int64]::MaxValue * 2; Write-Output (,$t); Write-Output $t',
    '$t = [double]::PositiveInfinity; Write-Output (,$t); Write-Output $t',
    '$t = [double]::NaN; Write-Output (,$t); Write-Output $t',
    '$t = 10, 20, 30, 20, 10 -ne 20; Write-Output (,$t); Write-Output $t',
    '$t = 10, 20, 30 -eq 20; Write-Output (,$t); Write-Output $t',
    '$t = 10 -ne 20; Write-Output (,$t); Write-Output $t',
    "$t = [string]('a', 'b'); Write-Output (,$t); Write-Output $t",
    "$OFS = '-'; $t = [string]('a', 'b'); Write-Output $t",
    '$OFS = \'-\'; Write-Output "$(1, 2)"',
    '$t = ([char]65).ToUpper(); Write-Output (,$t); Write-Output $t',
    "$t = ('A').ToUpper(); Write-Output (,$t); Write-Output $t",
    '$t = ([char]65).Substring(0); Write-Output (,$t); Write-Output $t',
    "$t = ('A').Substring(0); Write-Output (,$t); Write-Output $t",
    '$t = ([char]65).ToString(); Write-Output (,$t); Write-Output $t',
    '$t = [int][char]48; Write-Output (,$t); Write-Output $t',
    "$t = [int]'0'; Write-Output (,$t); Write-Output $t",
    "$h = @{}; $h[[char]65] = 1; $t = $h['A']; Write-Output (,$t)",
    "$h = @{}; $h['A'] = 1; $t = $h[[char]65]; Write-Output (,$t)",
    "$t = 1 + '2147483648'; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '5'; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '1e3'; Write-Output (,$t); Write-Output $t",
    "$t = [double]'1,5'; Write-Output (,$t); Write-Output $t",
    '$t = -bnot 0xFFFFFFFF; Write-Output (,$t); Write-Output $t',
    '$t = -bnot 0xFF; Write-Output (,$t); Write-Output $t',
    '$t = -bnot [byte]5; Write-Output (,$t); Write-Output $t',
    '$t = -bnot [uint32]7; Write-Output (,$t); Write-Output $t',
    '$t = -bnot 1L; Write-Output (,$t); Write-Output $t',
    '$t = -bnot 1.5; Write-Output (,$t); Write-Output $t',
    '$t = -bnot $null; Write-Output (,$t); Write-Output $t',
    "$t = -bnot '5'; Write-Output (,$t); Write-Output $t",
    "$t = -bnot 'abc'; Write-Output (,$t); Write-Output $t",
    '$t = -bnot [char]65; Write-Output (,$t); Write-Output $t',
    '$t = -bnot $true; Write-Output (,$t); Write-Output $t',
    '$t = -bnot 10d; Write-Output (,$t); Write-Output $t',
    '$t = -bnot 3000000000.0; Write-Output (,$t); Write-Output $t',
    '$t = +$null; Write-Output (,$t); Write-Output $t',
    '$t = +$true; Write-Output (,$t); Write-Output $t',
    '$t = +[char]65; Write-Output (,$t); Write-Output $t',
    '$t = +[byte]200; Write-Output (,$t); Write-Output $t',
    '$t = +[uint16]5; Write-Output (,$t); Write-Output $t',
    '$t = +[uint32]1; Write-Output (,$t); Write-Output $t',
    '$t = +[int64]5; Write-Output (,$t); Write-Output $t',
    '$t = +[single]1.5; Write-Output (,$t); Write-Output $t',
    '$t = +[decimal]1.5; Write-Output (,$t); Write-Output $t',
    '$t = +72; Write-Output (,$t); Write-Output $t',
    '$t = +1.5; Write-Output (,$t); Write-Output $t',
    "$t = +'80'; Write-Output (,$t); Write-Output $t",
    "$t = +'0x50'; Write-Output (,$t); Write-Output $t",
    "$t = +'1.5'; Write-Output (,$t); Write-Output $t",
    "$t = +'1e3'; Write-Output (,$t); Write-Output $t",
    "$t = +'5L'; Write-Output (,$t); Write-Output $t",
    "$t = +' 5 '; Write-Output (,$t); Write-Output $t",
    "$t = +'-0.0'; Write-Output (,$t); Write-Output $t",
    "$t = +'abc'; Write-Output (,$t); Write-Output $t",
    "$t = +'0b10'; Write-Output (,$t); Write-Output $t",
    '$t = +@(); Write-Output (,$t)',
    "$t = 'ab' * 0xFFFFFFFF; Write-Output (,$t); Write-Output $t",
    'Write-Output "abc".Length',
    "Write-Output 'abc'.Length",
    'Write-Output 1',
    'Write-Output -1',
    'Write-Output (-1)',
    'Write-Output -1.5',
    'Write-Output -1L',
    '$t = @(@(1, 2)); Write-Output (,$t); Write-Output $t.Count',
    '$t = @((1, 2)); Write-Output (,$t); Write-Output $t.Count',
    '$t = @(@(1, 2), 3); Write-Output (,$t); Write-Output $t.Count',
    '$t = ,(1, 2); Write-Output (,$t); Write-Output $t.Count',
    '$t = (1, 2), 3; Write-Output (,$t); Write-Output $t.Count',
    "$t = 'a', 1; Write-Output (,$t); Write-Output $t",
    '$t = [int]5; Write-Output (,$t); Write-Output $t',
    '$t = [long]5; Write-Output (,$t); Write-Output $t',
    '$t = [byte]5; Write-Output (,$t); Write-Output $t',
    '$t = [byte]300; Write-Output (,$t); Write-Output $t',
    '$t = [byte]-1; Write-Output (,$t); Write-Output $t',
    '$t = [sbyte]-5; Write-Output (,$t); Write-Output $t',
    '$t = [int16]7; Write-Output (,$t); Write-Output $t',
    '$t = [uint16]7; Write-Output (,$t); Write-Output $t',
    '$t = [uint32]7; Write-Output (,$t); Write-Output $t',
    '$t = [uint64]7; Write-Output (,$t); Write-Output $t',
    '$t = [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t',
    '$t = [int]2147483648; Write-Output (,$t); Write-Output $t',
    '$t = [int]1.5; Write-Output (,$t); Write-Output $t',
    '$t = [int]2.5; Write-Output (,$t); Write-Output $t',
    '$t = [int]1.4; Write-Output (,$t); Write-Output $t',
    '$t = [int]-1.5; Write-Output (,$t); Write-Output $t',
    '$t = [long]1.5; Write-Output (,$t); Write-Output $t',
    '$t = [double]5; Write-Output (,$t); Write-Output $t',
    '$t = [decimal]5; Write-Output (,$t); Write-Output $t',
    '$t = [single]1.5; Write-Output (,$t); Write-Output $t',
    '$t = [double]1.5d; Write-Output (,$t); Write-Output $t',
    '$t = [int]10d; Write-Output (,$t); Write-Output $t',
    '$t = [char]0; Write-Output (,$t); Write-Output $t',
    '$t = [char]65535; Write-Output (,$t); Write-Output $t',
    '$t = [char]65536; Write-Output (,$t); Write-Output $t',
    '$t = [char]-1; Write-Output (,$t); Write-Output $t',
    '$t = [int][char]65; Write-Output (,$t); Write-Output $t',
    '$t = [bool]0; Write-Output (,$t); Write-Output $t',
    '$t = [bool]1; Write-Output (,$t); Write-Output $t',
    "$t = [bool]''; Write-Output (,$t); Write-Output $t",
    "$t = [bool]'a'; Write-Output (,$t); Write-Output $t",
    '$t = [int]$true; Write-Output (,$t); Write-Output $t',
    '$t = [string]5; Write-Output (,$t); Write-Output $t',
    '$t = [string]1.5; Write-Output (,$t); Write-Output $t',
    '$t = [string]$true; Write-Output (,$t); Write-Output $t',
    '$t = [string]10d; Write-Output (,$t); Write-Output $t',
    "$t = [int]'5'; Write-Output (,$t); Write-Output $t",
    "$t = [int]' 5 '; Write-Output (,$t); Write-Output $t",
    "$t = [int]'abc'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'1e3'; Write-Output (,$t); Write-Output $t",
    "$t = [byte]'1e3'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'1_0'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'0b1010'; Write-Output (,$t); Write-Output $t",
    "$t = [int]''; Write-Output (,$t); Write-Output $t",
    "$t = [int]'   '; Write-Output (,$t); Write-Output $t",
    "$t = [int]'+7'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'007'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'.5'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'5.'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'1,000'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'1kb'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'0o17'; Write-Output (,$t); Write-Output $t",
    '$t = [int]"`t`r5`n"; Write-Output (,$t); Write-Output $t',
    "$t = [int]'7.5'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'2.5'; Write-Output (,$t); Write-Output $t",
    "$t = [byte]'-1'; Write-Output (,$t); Write-Output $t",
    "$t = [byte]'0x80'; Write-Output (,$t); Write-Output $t",
    "$t = [sbyte]'0x80'; Write-Output (,$t); Write-Output $t",
    "$t = [uint16]'0xFFFF'; Write-Output (,$t); Write-Output $t",
    "$t = [int]'0xFFFFFFFF'; Write-Output (,$t); Write-Output $t",
    "$t = [byte]'0x100'; Write-Output (,$t); Write-Output $t",
    "$t = [char]'A'; Write-Output (,$t); Write-Output $t",
    "$t = [char]'AB'; Write-Output (,$t); Write-Output $t",
    "$t = [char]''; Write-Output (,$t); Write-Output $t",
    "$t = [bool]'0'; Write-Output (,$t); Write-Output $t",
    "$t = [string]'foo'; Write-Output (,$t); Write-Output $t",
    '$t = [int]$null; Write-Output (,$t); Write-Output $t',
    '$t = [string]$null; Write-Output (,$t); Write-Output $t',
    '$t = [bool]$null; Write-Output (,$t); Write-Output $t',
    '$t = [char]$null; Write-Output (,$t); Write-Output $t',
    "$t = 'a' + $null; Write-Output (,$t); Write-Output $t",
    "$t = 'a' + $true; Write-Output (,$t); Write-Output $t",
    "$t = 'a' + 1.50d; Write-Output (,$t); Write-Output $t",
    "$t = 'a' + 1.5; Write-Output (,$t); Write-Output $t",
    "$t = 'a' + @(1, 2); Write-Output (,$t); Write-Output $t",
    "$t = [double]'1.5'; Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32('FFFFFFFF', 16); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32('80000000', 16); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32('0x10'); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32('1_0'); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32('7.5'); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32(' 5 '); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32('-10', 16); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToInt32('017', 8); Write-Output (,$t); Write-Output $t",
    "$t = [Convert]::ToByte('FF', 16); Write-Output (,$t); Write-Output $t",
    '$t = [Convert]::ToInt64(5); Write-Output (,$t); Write-Output $t',
    '$t = [Convert]::ToInt32(1.5); Write-Output (,$t); Write-Output $t',
    '$t = [Convert]::ToInt32(1.5d); Write-Output (,$t); Write-Output $t',
    '$t = [Convert]::ToInt32($null); Write-Output (,$t); Write-Output $t',
    '$t = [Convert]::ToChar(65); Write-Output (,$t); Write-Output $t',
    "$t = 'abc' -as [int]; Write-Output (,$t); Write-Output $t",
    '$t = 5 -as [long]; Write-Output (,$t); Write-Output $t',
    '$t = 300 -as [byte]; Write-Output (,$t); Write-Output $t',
    '$a = New-Object byte[] 1; $t = $a[0]; Write-Output (,$t); Write-Output $t',
    "$a = New-Object byte[] '0b10'; $t = $a.Count; Write-Output (,$t); Write-Output $t",
    "$a = New-Object byte[] '0o10'; $t = $a.Count; Write-Output (,$t); Write-Output $t",
    'function f { ,$args }; $t = f 1 2; Write-Output (,$t); Write-Output $t.Count',
    "$a = 10, 20, 30; $t = $a['1']; Write-Output (,$t); Write-Output $t",
    "$t = switch ('1') { 1 { 'number' } }; Write-Output (,$t); Write-Output $t",
    "$t = switch (1) { '1' { 'text' } }; Write-Output (,$t); Write-Output $t",
    "$t = switch ('0x10') { 16 { 'hex' } }; Write-Output (,$t); Write-Output $t",
    "$t = 'abc' -replace '(?<x>b)', '[${x}]'; Write-Output (,$t); Write-Output $t",
    "$null = 'abc' -match '(b)'; $t = $Matches[1]; Write-Output (,$t); Write-Output $t",
    "$a = 'a,b,c' -split ',', 2; $t = $a.Count; Write-Output (,$t); Write-Output $t",
    "$a = 'a,b,c' -split ',', 2; $t = $a[1]; Write-Output (,$t); Write-Output $t",
    '$t = [string]1E20; Write-Output (,$t); Write-Output $t',
    '$t = [string]0.0000001; Write-Output (,$t); Write-Output $t',
    '$t = [string]1.5E-7; Write-Output (,$t); Write-Output $t',
    '$t = 1 -ceq 1; Write-Output (,$t); Write-Output $t',
    "$t = 'A' -ceq 'a'; Write-Output (,$t); Write-Output $t",
    "$t = 'A' -ieq 'a'; Write-Output (,$t); Write-Output $t",
    '$t = [array]5; Write-Output (,$t); Write-Output $t.Count',
    '$i = 0; if ($false -and ($i++)) { }; $t = $i; Write-Output (,$t); Write-Output $t',
    '$i = 0; if ($true -or ($i++)) { }; $t = $i; Write-Output (,$t); Write-Output $t',
    "$a = @(0); $t = if ($a) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    "$a = @(0, 0); $t = if ($a) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    'function f { $i = 0; $i++; $i++; $i }; $t = f; Write-Output (,$t); Write-Output $t',
    'function f { $i = 5; ++$i; $i--; --$i; ($i++); $i }; $t = @(f); Write-Output $t.Count; '
    'foreach ($e in $t) { Write-Output $e }',
    '$i = 5; $s = "[$($i++)][$(++$i)][$(($i++))]"; Write-Output $s; Write-Output $i',
    '$i = 5; $t = @($i++; ++$i; ($i--)); Write-Output $t.Count; foreach ($e in $t) { Write-Output $e }',
    '$t = @(New-Object byte[] 2); Write-Output $t.Count; Write-Output (,$t[0])',
    'function f { New-Object byte[] 2 }; $t = @(f); Write-Output $t.Count; $u = f; Write-Output (,$u)',
    'function g { ,(1, 2) }; function zqh { g }; $t = @(zqh); Write-Output $t.Count; $u = zqh; Write-Output (,$u)',
    "function f { $s = 'abc'; $s++; $s }; $t = f; Write-Output (,$t); Write-Output $t",
    'function g { ,(1, 2) }; $t = @(g); Write-Output $t.Count; Write-Output (,$t[0])',
    "$t = @('1') -contains 1; Write-Output (,$t); Write-Output $t",
    "$t = @(1) -contains '1'; Write-Output (,$t); Write-Output $t",
    "$t = 'a*' -like 'a`*'; Write-Output (,$t); Write-Output $t",
    "$t = 'ab' -like 'a`*'; Write-Output (,$t); Write-Output $t",
    "$t = 'b' -like '[!a]'; Write-Output (,$t); Write-Output $t",
    "$t = '1_0' -band 15; Write-Output (,$t); Write-Output $t",
    '$t = [byte]400; Write-Output (,$t); Write-Output $t',
    '$t = [byte](200 * 2); Write-Output (,$t); Write-Output $t',
    'function f { $null; 1; $null }; $t = f; Write-Output $t.Count; Write-Output (,$t)',
    "$t = 'ſ' -match 's'; Write-Output (,$t); Write-Output $t",
    "$t = 'ſ' -cmatch 's'; Write-Output (,$t); Write-Output $t",
    '$t = 2147483647 * 2147483647; Write-Output (,$t); Write-Output $t',
    '$t = 9223372036854775807L + 1; Write-Output (,$t); Write-Output $t',
    '$t = 9223372036854775807L - -1L; Write-Output (,$t); Write-Output $t',
    '$t = -2147483648 - 9223372036854775807L; Write-Output (,$t); Write-Output $t',
    '$t = -2147483648 % -1; Write-Output (,$t); Write-Output $t',
    '$t = -2147483648 / -1; Write-Output (,$t); Write-Output $t',
    '$t = 0 - [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t',
    '$t = 1 + [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t',
    '$t = [uint64]18446744073709551615 + 1; Write-Output (,$t); Write-Output $t',
    '$t = -1 * [uint64]1; Write-Output (,$t); Write-Output $t',
    '$t = 2147483647 * [uint32]4294967295; Write-Output (,$t); Write-Output $t',
    '$t = -1 -band [uint32]1; Write-Output (,$t); Write-Output $t',
    '$t = 1 / [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t',
    '$t = 0 + [char]65; Write-Output (,$t); Write-Output $t',
    '$t = [char]48 -band [byte]255; Write-Output (,$t); Write-Output $t',
    '$t = [char]48 -bxor [char]48; Write-Output (,$t); Write-Output $t',
    '$t = 1.5 * [char]48; Write-Output (,$t); Write-Output $t',
    '$t = [char]48 - 0.0; Write-Output (,$t); Write-Output $t',
    '$t = [char]65 -bxor 32; Write-Output (,$t); Write-Output $t',
    "$t = 0 + '5'; Write-Output (,$t); Write-Output $t",
    "$t = $true + ''; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '0xFFFFFFFF'; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '1kb'; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '1.5L'; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '1e400'; Write-Output (,$t); Write-Output $t",
    '$t = [decimal]::MaxValue % 1.5d; Write-Output (,$t); Write-Output $t',
    '$t = [decimal]::MaxValue % 1; Write-Output (,$t); Write-Output $t',
    '$t = 1d + 0.1; Write-Output (,$t); Write-Output $t',
    '$t = 1d - 0.1; Write-Output (,$t); Write-Output $t',
    '$t = [byte]1 -shl 4; Write-Output (,$t); Write-Output $t',
    '$t = [byte]1 -shl -1; Write-Output (,$t); Write-Output $t',
    '$t = [single]1.5 -shl 1; Write-Output (,$t); Write-Output $t',
    '$t = 1L -shl 64; Write-Output (,$t); Write-Output $t',
    '$t = $true + 9223372036854775807L; Write-Output (,$t); Write-Output $t',
    '$t = $null + $true; Write-Output (,$t); Write-Output $t',
    '$t = $null -band [uint32]1; Write-Output (,$t); Write-Output $t',
    '$t = $true * 1.5d; Write-Output (,$t); Write-Output $t',
    '$t = 1.5 / -0.0; Write-Output (,$t); Write-Output $t',
    "$t = 'ab' * 1.5; Write-Output (,$t); Write-Output $t",
    '$v = [single]1.5; $t = $v -shl 1; Write-Output (,$t); Write-Output $t',
    '$v = [single]1.5; $t = $v + 1; Write-Output (,$t); Write-Output $t',
    '$t = [single]1.5 + 1; Write-Output (,$t); Write-Output $t',
    '$v = $null; $t = $v -band [uint32]1; Write-Output (,$t); Write-Output $t',
    '$l = [byte]1; $r = 4; $t = $l -shl $r; Write-Output (,$t); Write-Output $t',
    "$t = 1 + ' 7 '; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '+5'; Write-Output (,$t); Write-Output $t",
    "$t = 1 + '  '; Write-Output (,$t); Write-Output $t",
    "$t = '5' - 1; Write-Output (,$t); Write-Output $t",
    "$t = 1 - '5'; Write-Output (,$t); Write-Output $t",
    "$t = '5' * 2; Write-Output (,$t); Write-Output $t",
    "$t = '10' -band 6; Write-Output (,$t); Write-Output $t",
    "$t = '5' / 2; Write-Output (,$t); Write-Output $t",
    "$t = '1e400' + 1; Write-Output (,$t); Write-Output $t",
    '$t = $true + 1; Write-Output (,$t); Write-Output $t',
    '$t = 1 + $true; Write-Output (,$t); Write-Output $t',
    '$t = $true - 1; Write-Output (,$t); Write-Output $t',
    '$t = 1 - $true; Write-Output (,$t); Write-Output $t',
    '$t = $true * 2; Write-Output (,$t); Write-Output $t',
    '$t = 2 * $true; Write-Output (,$t); Write-Output $t',
    '$t = $true -band 1; Write-Output (,$t); Write-Output $t',
    '$t = $true + $true; Write-Output (,$t); Write-Output $t',
    '$t = $false + 1; Write-Output (,$t); Write-Output $t',
    '$t = $true / 1; Write-Output (,$t); Write-Output $t',
    '$t = $true + 1.5; Write-Output (,$t); Write-Output $t',
    '$t = $true -bxor $false; Write-Output (,$t); Write-Output $t',
    '$t = @(1, 2) + @(3, 4); Write-Output (,$t); Write-Output $t.Count',
    '$t = @(1, 2) + 5; Write-Output (,$t); Write-Output $t.Count',
    '$t = 5 + @(1, 2); Write-Output (,$t); Write-Output $t.Count',
    '$t = @(1, 2) * 2; Write-Output (,$t); Write-Output $t.Count',
    '$t = 2 * @(1, 2); Write-Output (,$t); Write-Output $t.Count',
    '$t = @(1, 2) -band 1; Write-Output (,$t); Write-Output $t.Count',
    '$t = @() + 1; Write-Output (,$t); Write-Output $t.Count',
    '$t = @(1, 2) + $null; Write-Output (,$t); Write-Output $t.Count',
    '$t = $null + @(1, 2); Write-Output (,$t); Write-Output $t.Count',
    "$t = @(1, 2) + 'a'; Write-Output (,$t); Write-Output $t.Count",
    '$t = @(1, 2) - 1; Write-Output (,$t); Write-Output $t.Count',
    '$t = @(1, 2) * 0; Write-Output (,$t); Write-Output $t.Count',
    "$t = $null + 'abc'; Write-Output (,$t); Write-Output $t",
    '$t = $null + [char]65; Write-Output (,$t); Write-Output $t',
    '$t = $null + 1.5d; Write-Output (,$t); Write-Output $t',
    '$t = $true -and $true; Write-Output (,$t); Write-Output $t',
    '$t = 1 -and 2; Write-Output (,$t); Write-Output $t',
    '$t = 1 -and 0; Write-Output (,$t); Write-Output $t',
    '$t = 0 -or 0; Write-Output (,$t); Write-Output $t',
    '$t = $true -xor $true; Write-Output (,$t); Write-Output $t',
    '$t = 5 -xor 0; Write-Output (,$t); Write-Output $t',
    "$t = 'abc' -and $true; Write-Output (,$t); Write-Output $t",
    "$t = '' -or $false; Write-Output (,$t); Write-Output $t",
    "$t = '0' -and $true; Write-Output (,$t); Write-Output $t",
    "$t = 'false' -and $true; Write-Output (,$t); Write-Output $t",
    "$t = ' ' -and $true; Write-Output (,$t); Write-Output $t",
    '$t = [char]0 -or $false; Write-Output (,$t); Write-Output $t',
    "$t = [char]'0' -and $true; Write-Output (,$t); Write-Output $t",
    '$t = 0.0 -or $false; Write-Output (,$t); Write-Output $t',
    '$t = -0.0 -or $false; Write-Output (,$t); Write-Output $t',
    '$t = 0.0d -or $false; Write-Output (,$t); Write-Output $t',
    '$t = [uint64]0 -or $false; Write-Output (,$t); Write-Output $t',
    '$t = $null -or $false; Write-Output (,$t); Write-Output $t',
    '$t = @() -or $false; Write-Output (,$t); Write-Output $t',
    '$t = @(0) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = @(0, 0) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = @($false) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = @($null) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = @(@()) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = @(1, 2) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = [bool][char]0; Write-Output (,$t); Write-Output $t',
    "$t = [bool][char]'0'; Write-Output (,$t); Write-Output $t",
    '$t = [bool]0.0; Write-Output (,$t); Write-Output $t',
    '$t = [bool]-0.0; Write-Output (,$t); Write-Output $t',
    '$t = [bool]0.0d; Write-Output (,$t); Write-Output $t',
    '$t = [bool](0.0 / 0.0); Write-Output (,$t); Write-Output $t',
    '$t = [bool]@(); Write-Output (,$t); Write-Output $t',
    '$t = [bool]@(0); Write-Output (,$t); Write-Output $t',
    '$t = [bool]@(0, 0); Write-Output (,$t); Write-Output $t',
    '$t = [bool]@($false); Write-Output (,$t); Write-Output $t',
    '$t = [bool]@($null); Write-Output (,$t); Write-Output $t',
    '$t = [bool]@(@()); Write-Output (,$t); Write-Output $t',
    "$t = [bool]' '; Write-Output (,$t); Write-Output $t",
    "$t = [bool]'false'; Write-Output (,$t); Write-Output $t",
    '$t = -not @(); Write-Output (,$t); Write-Output $t',
    '$t = -not @(0); Write-Output (,$t); Write-Output $t',
    "$t = -not '0'; Write-Output (,$t); Write-Output $t",
    '$t = -not [char]0; Write-Output (,$t); Write-Output $t',
    "$t = if ([char]0) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    "$t = if ('0') { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    "$t = if (@(@())) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    '$t = (,(,0)) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = (,(,@())) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = (,[char]0) -and $true; Write-Output (,$t); Write-Output $t',
    "$t = (,'') -and $true; Write-Output (,$t); Write-Output $t",
    "$t = (,' ') -and $true; Write-Output (,$t); Write-Output $t",
    '$t = (,0.0) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = (,0.0d) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = [bool](,(,0)); Write-Output (,$t); Write-Output $t',
    '$t = [bool](,[char]0); Write-Output (,$t); Write-Output $t',
    '$t = -not (,[char]0); Write-Output (,$t); Write-Output $t',
    "$t = if ((,[char]0)) { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    "$t = - '0'; Write-Output (,$t); Write-Output $t",
    "$t = - 'abc'; Write-Output (,$t); Write-Output $t",
    "$t = - '5'; Write-Output (,$t); Write-Output $t",
    "$t = if (- '0') { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    '$t = (,@(1, 2)) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = (,$true) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = [byte]0 -or $false; Write-Output (,$t); Write-Output $t',
    '$t = 0L -or $false; Write-Output (,$t); Write-Output $t',
    '$t = 1.5d -and $true; Write-Output (,$t); Write-Output $t',
    '$t = $true -and [char]0; Write-Output (,$t); Write-Output $t',
    "$t = $true -and ''; Write-Output (,$t); Write-Output $t",
    '$t = $true -and @(); Write-Output (,$t); Write-Output $t',
    '$t = [char]65 -and $true; Write-Output (,$t); Write-Output $t',
    '$t = @() * [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t.Count',
    '$t = @() * 5000; Write-Output (,$t); Write-Output $t.Count',
    '$t = (,@()) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = (,(,(,0))) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = (,1) -and $true; Write-Output (,$t); Write-Output $t',
    "$t = (,'a') -and $true; Write-Output (,$t); Write-Output $t",
    '$t = (,[char]65) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = @(1, 2, 3) -and $true; Write-Output (,$t); Write-Output $t',
    '$t = [bool](,@()); Write-Output (,$t); Write-Output $t',
    '$t = [bool](,1); Write-Output (,$t); Write-Output $t',
    '$t = - 0; Write-Output (,$t); Write-Output $t',
    '$t = - 5; Write-Output (,$t); Write-Output $t',
    '$t = - 0.0; Write-Output (,$t); Write-Output $t',
    '$t = - 1.5; Write-Output (,$t); Write-Output $t',
    '$t = - $null; Write-Output (,$t); Write-Output $t',
    '$t = - $true; Write-Output (,$t); Write-Output $t',
    '$t = - $false; Write-Output (,$t); Write-Output $t',
    '$t = - [char]65; Write-Output (,$t); Write-Output $t',
    '$t = - [char]0; Write-Output (,$t); Write-Output $t',
    '$t = - 1.5d; Write-Output (,$t); Write-Output $t',
    '$t = - [byte]5; Write-Output (,$t); Write-Output $t',
    '$t = - [uint32]1; Write-Output (,$t); Write-Output $t',
    '$t = - (-2147483648); Write-Output (,$t); Write-Output $t',
    '$t = - 9223372036854775807L; Write-Output (,$t); Write-Output $t',
    '$t = - [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t',
    '$t = - @(); Write-Output (,$t); Write-Output $t',
    "$t = - '1e3'; Write-Output (,$t); Write-Output $t",
    "$t = - ' 5 '; Write-Output (,$t); Write-Output $t",
    "$t = - ''; Write-Output (,$t); Write-Output $t",
    '$t = [bool][sbyte]0; Write-Output (,$t); Write-Output $t',
    '$t = [bool][int16]0; Write-Output (,$t); Write-Output $t',
    '$t = [bool][uint16]0; Write-Output (,$t); Write-Output $t',
    '$t = [bool][uint32]0; Write-Output (,$t); Write-Output $t',
    '$t = [bool]1.5d; Write-Output (,$t); Write-Output $t',
    '$t = [bool](,$null); Write-Output (,$t); Write-Output $t',
    '$t = [bool](,@(1, 2)); Write-Output (,$t); Write-Output $t',
    '$t = [bool]@(0, 0, 0); Write-Output (,$t); Write-Output $t',
    "$t = -not (- '0'); Write-Output (,$t); Write-Output $t",
    "$t = (- '0') -and $true; Write-Output (,$t); Write-Output $t",
    "$t = if (- '5') { 'yes' } else { 'no' }; Write-Output (,$t); Write-Output $t",
    '$t = $null -eq 0; Write-Output (,$t); Write-Output $t',
    '$t = 0 -eq $null; Write-Output (,$t); Write-Output $t',
    '$t = $null -eq $null; Write-Output (,$t); Write-Output $t',
    "$t = '' -eq 0; Write-Output (,$t); Write-Output $t",
    "$t = '' -eq '0'; Write-Output (,$t); Write-Output $t",
    "$t = $null -eq ''; Write-Output (,$t); Write-Output $t",
    "$t = '' -eq $null; Write-Output (,$t); Write-Output $t",
    "$t = '0' -eq 0; Write-Output (,$t); Write-Output $t",
    "$t = 0 -eq '0'; Write-Output (,$t); Write-Output $t",
    "$t = '1.0' -eq 1; Write-Output (,$t); Write-Output $t",
    "$t = 1 -eq '1.0'; Write-Output (,$t); Write-Output $t",
    '$t = $null -lt 1; Write-Output (,$t); Write-Output $t',
    "$t = '10' -lt '9'; Write-Output (,$t); Write-Output $t",
    "$t = '10' -lt 9; Write-Output (,$t); Write-Output $t",
    "$t = 10 -lt '9'; Write-Output (,$t); Write-Output $t",
    "$t = '10' -ge 9; Write-Output (,$t); Write-Output $t",
    "$t = 10 -ge '9'; Write-Output (,$t); Write-Output $t",
    "$t = '10' -ne 10; Write-Output (,$t); Write-Output $t",
    "$t = 10 -ne '10'; Write-Output (,$t); Write-Output $t",
    "$t = 'B' -gt 'a'; Write-Output (,$t); Write-Output $t",
    "$t = 'B' -cgt 'a'; Write-Output (,$t); Write-Output $t",
    "$t = 'B' -igt 'a'; Write-Output (,$t); Write-Output $t",
    "$t = '10' -cle '9'; Write-Output (,$t); Write-Output $t",
    '$t = $true -eq 1; Write-Output (,$t); Write-Output $t',
    '$t = $true -eq 2; Write-Output (,$t); Write-Output $t',
    '$t = 2 -eq $true; Write-Output (,$t); Write-Output $t',
    "$t = $true -eq 'abc'; Write-Output (,$t); Write-Output $t",
    "$t = 'abc' -eq $true; Write-Output (,$t); Write-Output $t",
    "$t = $true -eq ''; Write-Output (,$t); Write-Output $t",
    '$t = $false -eq 0; Write-Output (,$t); Write-Output $t',
    '$t = $true -ne 2; Write-Output (,$t); Write-Output $t',
    '$t = $true -gt $false; Write-Output (,$t); Write-Output $t',
    '$t = $false -lt 5; Write-Output (,$t); Write-Output $t',
    "$t = $true -ge 'abc'; Write-Output (,$t); Write-Output $t",
    '$t = $null -ne 0; Write-Output (,$t); Write-Output $t',
    '$t = $null -ne $null; Write-Output (,$t); Write-Output $t',
    "$t = $null -lt 'abc'; Write-Output (,$t); Write-Output $t",
    '$t = $null -gt 1; Write-Output (,$t); Write-Output $t',
    '$t = $null -ge 1; Write-Output (,$t); Write-Output $t',
    '$t = $null -le 1; Write-Output (,$t); Write-Output $t',
    '$t = 1 -lt $null; Write-Output (,$t); Write-Output $t',
    '$t = 1 -gt $null; Write-Output (,$t); Write-Output $t',
    '$t = 1 -le $null; Write-Output (,$t); Write-Output $t',
    '$t = 1 -ge $null; Write-Output (,$t); Write-Output $t',
    '$t = 1 -ne $null; Write-Output (,$t); Write-Output $t',
    "$t = 'abc' -lt $null; Write-Output (,$t); Write-Output $t",
    '$t = $false -eq $null; Write-Output (,$t); Write-Output $t',
    '$t = $null -eq $false; Write-Output (,$t); Write-Output $t',
    '$t = $true -eq $null; Write-Output (,$t); Write-Output $t',
    '$t = 0 -gt $null; Write-Output (,$t); Write-Output $t',
    '$t = $null -lt 0; Write-Output (,$t); Write-Output $t',
    "$t = '' -gt $null; Write-Output (,$t); Write-Output $t",
    "$t = $null -lt ''; Write-Output (,$t); Write-Output $t",
    '$t = $false -gt $null; Write-Output (,$t); Write-Output $t',
    "$t = 1 -lt 'abc'; Write-Output (,$t); Write-Output $t",
    "$t = 1 -gt 'abc'; Write-Output (,$t); Write-Output $t",
    "$t = 1 -eq 'abc'; Write-Output (,$t); Write-Output $t",
    "$t = 1 -ne 'abc'; Write-Output (,$t); Write-Output $t",
    "$t = 1 -lt '5'; Write-Output (,$t); Write-Output $t",
    '$t = 79228162514264337593543950335d; Write-Output (,$t); Write-Output $t',
    '$t = -79228162514264337593543950335d; Write-Output (,$t); Write-Output $t',
    '$t = - 79228162514264337593543950335d; Write-Output (,$t); Write-Output $t',
    '$t = 7922816251426433759354395033.5d; Write-Output (,$t); Write-Output $t',
    '$t = 1.2345678901234567890123456789d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950335d - 1d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950334d + 1d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950335d + 1d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950335d * 1d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950335d / 1d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950335d - -1d; Write-Output (,$t); Write-Output $t',
    '$t = 1.2345678901234567890123456789d + 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.50d + 1.50d; Write-Output (,$t); Write-Output $t',
    '$t = 1d / 3d; Write-Output (,$t); Write-Output $t',
    '$t = 1d / 0d; Write-Output (,$t); Write-Output $t',
    '$t = [string]1.50d; Write-Output (,$t); Write-Output $t',
    '$t = [string]0.5d; Write-Output (,$t); Write-Output $t',
    "$t = 'a' + 0.5d; Write-Output (,$t); Write-Output $t",
    "$t = 'a' + $false; Write-Output (,$t); Write-Output $t",
    '$t = [string]$false; Write-Output (,$t); Write-Output $t',
    "$t = 'a' + 1L; Write-Output (,$t); Write-Output $t",
    '$t = [string]1L; Write-Output (,$t); Write-Output $t',
    "$t = 'a' + 79228162514264337593543950335d; Write-Output (,$t); Write-Output $t",
    '$t = [string]79228162514264337593543950335d; Write-Output (,$t); Write-Output $t',
    "$t = 'a' + [uint64]18446744073709551615; Write-Output (,$t); Write-Output $t",
    '$t = [string][uint64]18446744073709551615; Write-Output (,$t); Write-Output $t',
    "$t = 'a' + -1.50d; Write-Output (,$t); Write-Output $t",
    '$t = [string]-1.50d; Write-Output (,$t); Write-Output $t',
    "$t = 'a' + [char]65; Write-Output (,$t); Write-Output $t",
    '$t = - 0d; Write-Output (,$t); Write-Output $t',
    '$t = - 0.0d; Write-Output (,$t); Write-Output $t',
    '$t = 79228162514264337593543950335d + 0d; Write-Output (,$t); Write-Output $t',
    "$t = '1000' -eq 1e3d; Write-Output (,$t); Write-Output $t",
    "$t = 'a' + 1e3d; Write-Output (,$t); Write-Output $t",
    "$t = 'x' + 1.0d; Write-Output (,$t); Write-Output $t",
    "$t = [char]48 * '1'; Write-Output (,$t); Write-Output $t",
    "$t = $true * '1'; Write-Output (,$t); Write-Output $t",
    '$t = [char]48 * 2; Write-Output (,$t); Write-Output $t',
    '$t = 2 * [char]48; Write-Output (,$t); Write-Output $t',
    '$t = $true - 1.0d; Write-Output (,$t); Write-Output $t',
    '$t = $true + 1.0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.0d - $true; Write-Output (,$t); Write-Output $t',
    "$t = [char]48 - '1'; Write-Output (,$t); Write-Output $t",
    '$t = $true - 1.5; Write-Output (,$t); Write-Output $t',
    '$t = $true / 1.0d; Write-Output (,$t); Write-Output $t',
    "$t = [char]48 -eq '0'; Write-Output (,$t); Write-Output $t",
    '$t = [char]48 -eq 48; Write-Output (,$t); Write-Output $t',
    '$t = [char]65 -eq [char]97; Write-Output (,$t); Write-Output $t',
    '$t = [char]65 -ceq [char]97; Write-Output (,$t); Write-Output $t',
    '$t = [char]97 -lt [char]66; Write-Output (,$t); Write-Output $t',
    '$t = [char]65 -lt [char]97; Write-Output (,$t); Write-Output $t',
    "$t = 'ss' -eq [char]0x00DF; Write-Output (,$t); Write-Output $t",
    "$t = [char]0x00DF -eq 'ss'; Write-Output (,$t); Write-Output $t",
    '$t = $true -lt 2; Write-Output (,$t); Write-Output $t',
    '$t = $true -gt 2; Write-Output (,$t); Write-Output $t',
    "$t = $true -eq '0'; Write-Output (,$t); Write-Output $t",
    '$t = $null -lt -5; Write-Output (,$t); Write-Output $t',
    '$t = $null -gt -5; Write-Output (,$t); Write-Output $t',
    '$t = $null -le -5; Write-Output (,$t); Write-Output $t',
    '$t = @(1, 2) -eq $null; Write-Output (,$t); Write-Output $t',
    "$t = '2' -lt '10'; Write-Output (,$t); Write-Output $t",
    "$t = '10' -le '9'; Write-Output (,$t); Write-Output $t",
    "$t = '10' -gt 9; Write-Output (,$t); Write-Output $t",
    '$t = 9.9999999999999999999999999999d + 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.0d; Write-Output (,$t); Write-Output $t',
    '$t = [string]1.0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.0d + 0d; Write-Output (,$t); Write-Output $t',
    "$t = 'x' + 1.10d; Write-Output (,$t); Write-Output $t",
    '$t = [string]1.10d; Write-Output (,$t); Write-Output $t',
    '$t = 1.10d; Write-Output (,$t); Write-Output $t',
    '$t = [string]1.000d; Write-Output (,$t); Write-Output $t',
    "$t = 'x' + 2.0d; Write-Output (,$t); Write-Output $t",
    '$t = [string]2.0d; Write-Output (,$t); Write-Output $t',
    '$t = [string]0.0d; Write-Output (,$t); Write-Output $t',
    "$z = 1.0d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t",
    "$z = 1.10d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t",
    '$z = 1.0d; $t = $z + 0d; Write-Output (,$t); Write-Output $t',
    "$t = 'x' + 1.00d; Write-Output (,$t); Write-Output $t",
    "$t = 'x' + 1.000d; Write-Output (,$t); Write-Output $t",
    "$t = 'x' + 1.100d; Write-Output (,$t); Write-Output $t",
    "$t = 'x' + 10.0d; Write-Output (,$t); Write-Output $t",
    "$t = 'x' + 0.0d; Write-Output (,$t); Write-Output $t",
    "$t = 'x' + 1.2300d; Write-Output (,$t); Write-Output $t",
    "$z = 1.00d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t",
    "$z = 1.000d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t",
    "$z = 1.100d; $t = 'x' + $z; Write-Output (,$t); Write-Output $t",
    '$t = 1.00d + 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.000d + 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.10d + 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.100d + 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.0d - 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.0d * 1d; Write-Output (,$t); Write-Output $t',
    '$t = 1.0d / 1d; Write-Output (,$t); Write-Output $t',
    '$t = 2.50d + 0d; Write-Output (,$t); Write-Output $t',
    '$t = 1.500d + 1.500d; Write-Output (,$t); Write-Output $t',
    '$t = 1.0d + 2.0d; Write-Output (,$t); Write-Output $t',
    '$z = 1.00d; $t = $z + 0d; Write-Output (,$t); Write-Output $t',
    '$z = 1.100d; $t = $z + 0d; Write-Output (,$t); Write-Output $t',
    '$z = 1.50d; $t = $z + 1.50d; Write-Output (,$t); Write-Output $t',
    '$t = - 1.0d; Write-Output (,$t); Write-Output $t',
    '$t = - 1.00d; Write-Output (,$t); Write-Output $t',
    '$t = - 1.10d; Write-Output (,$t); Write-Output $t',
    '$z = 1.0d; $t = - $z; Write-Output (,$t); Write-Output $t',
    '$t = [string]1.00d; Write-Output (,$t); Write-Output $t',
    '$t = [string]1.100d; Write-Output (,$t); Write-Output $t',
    "$t = 'x' + (1.0d); Write-Output (,$t); Write-Output $t",
    "$t = 'x' + [decimal]'1.0'; Write-Output (,$t); Write-Output $t",

    #: What a reflection property read is asked to preserve the behaviour of. The first two pin
    #: the spellings a rewrite of one stands on — the one-argument `GetValue` and the two-argument
    #: one, which a non-indexed property accepts only if 5.1 accepts it at all — and the third pins
    #: that the value `GetProperty` hands back and the direct member name are the same instance,
    #: which is what a rewrite of the read as the member claims.
    "Write-Output ([Text.Encoding].GetProperty('UTF8').GetValue($Null))",
    "Write-Output ([Text.Encoding].GetProperty('UTF8').GetValue($Null, $Null))",
    "Write-Output ([object]::ReferenceEquals("
    "[Text.Encoding].GetProperty('UTF8').GetValue($Null), [Text.Encoding]::UTF8))",

    #: What a reflection method call is asked to preserve the behaviour of: the fold of a
    #: literal argument, the fold through the member call an argument's origin is judged by, and
    #: the vouch itself.
    "$t = [Convert].GetMethod('FromBase64String', [type[]]@([string]))"
    ".Invoke($Null, @('aGk=')); Write-Output (,$t); Write-Output $t",
    "$sb = New-Object Text.StringBuilder -ArgumentList 'aGk='; $x = $sb.ToString(); "
    "$t = [Convert].GetMethod('FromBase64String', [type[]]@([string]))"
    ".Invoke($Null, @($x)); Write-Output (,$t); Write-Output $t",
    "$t = [Text.StringBuilder]::new('ab').ToString(); Write-Output (,$t); Write-Output $t",

    #: What a store into an element leaves there, by the type of the array stored into, and the
    #: type of array each producer hands out.
    "$a = [int[]](1, 2); $a[0] = '5'; $t = $a[0]; Write-Output (,$t); Write-Output ($t + 1)",
    '$a = [int[]](1, 2); $a[0] = 2.5; $t = $a[0]; Write-Output (,$t); Write-Output $t',
    '$a = [byte[]](1, 2); $a[0] = 300; $t = $a[0]; Write-Output (,$t); Write-Output $t',
    "$a = New-Object byte[] 1; $a[0] = '7'; $t = $a[0]; Write-Output (,$t); Write-Output $t",
    '$a = New-Object char[] 1; $a[0] = 72; $t = $a[0]; Write-Output (,$t); Write-Output $t',
    "$a = @(1, 2); $a[0] = '5'; $t = $a[0]; Write-Output (,$t); Write-Output ($t + 1)",
    "$a = 'a,b' -split ','; $a[0] = 5; $t = $a[0]; Write-Output (,$t); Write-Output ($t + 1)",
    "$a = 'a,b' -split ','; $a[0] = $null; $t = $a[0]; Write-Output (,$t); Write-Output ($null -eq $t)",
    "$a = 'a,b' -split ','; Write-Output (,$a)",
    "$a = 'a,b'.Split(','); Write-Output (,$a)",
    "$a = [Text.Encoding]::ASCII.GetBytes('ab'); Write-Output (,$a)",
    "$a = [Convert]::FromBase64String('aGk='); Write-Output (,$a)",
    '$a = New-Object byte[] 2; Write-Output (,$a)',
    '$a = [int[]](1, 2); Write-Output (,$a)',

    #: What the operators make of an array whose elements have one type, and whether an array
    #: shares its elements with the arrays built from it.
    "foreach ($b in ([byte[]]@()), ([byte[]](0)), ([byte[]](1, 2)), ([char[]]''), ([char[]]'a'), ([char[]][char]0)) "
    '{ Write-Output ([bool]$b) }',
    '$b = [byte[]](1, 2); $t = $b + 3; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }',
    '$t = [byte[]](1, 2) + 3; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }',
    '$b = [byte[]](1, 2); $t = $b * 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }',
    '$t = [byte[]](1, 2) * 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }',
    '$b = [byte[]](1, 2); $t = $b -eq 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }',
    '$t = [byte[]](1, 2) -eq 2; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }',
    "$c = [char[]]'ab'; $t = $c -eq 'a'; Write-Output (,$t); foreach ($e in $t) { Write-Output $e }",
    '$s = [string[]]@(); $t = $s -and $true; Write-Output (,$t)',
    "$c = [char[]]'ab'; $t = @(0) + $c; Write-Output (,$t); Write-Output $t.Count; foreach ($e in $t) { Write-Output $e }",
    '$a = [byte[]](1, 2); $b = [byte[]]$a; $b[0] = 9; Write-Output $a[0]; Write-Output ([object]::ReferenceEquals($a, $b))',
    '$k = 1, 2; $b = $null; $b += $k; $b[0] = 9; Write-Output $k[0]',
    '$i = 1, 2; $o = @(0) + (,$i); $o[1][0] = 9; Write-Output $i[0]',

    #: What a variable holds that was assigned a call writing nothing, and what each reader of it
    #: makes of that.
    "function g { }; $x = g; $x; Write-Output 'a'; Write-Output $x; Write-Output 'b'; "
    'Write-Output @($x).Count; Write-Output ($null -eq $x); Write-Output ($x + 1)',
    "function g { }; $x = g; $x | ForEach-Object { 'ran' }; Write-Output 'end'",
    "function g { }; $x = g; foreach ($i in $x) { 'loop' }; Write-Output 'end'",
    'function g { }; $x = g; function zqh($p) { Write-Output ($null -eq $p); Write-Output @($p).Count }; zqh $x',
    'function g { }; $x = g; $y = $x; Write-Output @($y).Count',
    'function g { }; $x = g; $y = @($x, 1); Write-Output $y.Count',
    '$x = Write-Output 1 > $null; Write-Output @($x).Count',

    #: The width a shift computes at, for operands narrower than an Int32.
    '$t = [byte]255 -shl 1; Write-Output (,$t); Write-Output $t',
    '$t = [byte]65 -shl 7; Write-Output (,$t); Write-Output $t',
    '$t = [byte]1 -shl 32; Write-Output (,$t); Write-Output $t',
    '$t = [byte]255 -shr 1; Write-Output (,$t); Write-Output $t',
    '$t = [sbyte]64 -shl 1; Write-Output (,$t); Write-Output $t',
    '$t = [int16]16384 -shl 2; Write-Output (,$t); Write-Output $t',
    '$t = [uint32]4294967295 -shl 1; Write-Output (,$t); Write-Output $t',
    '$l = [byte]255; $r = 1; $t = $l -shl $r; Write-Output (,$t); Write-Output $t',
    '$l = [byte]65; $r = 7; $t = $l -shl $r; Write-Output (,$t); Write-Output $t',
    '$l = [byte]1; $r = -1; $t = $l -shl $r; Write-Output (,$t); Write-Output $t',
    '$l = [byte]1; $r = 32; $t = $l -shl $r; Write-Output (,$t); Write-Output $t',
    "$b = [Convert]::FromBase64String('QQ=='); $t = $b[0] -shl 7; Write-Output (,$t); Write-Output $t",
)


#: What each fact of `refinery.lib.scripts.ps1.data.CALL_FACTS` rests on: the call over every kind
#: of argument the fact covers, and what it hands back. The last row is why no fact about a command
#: holds where the script binds default parameter values. They are a table of their own rather than
#: rows of `TYPES`, because what they measure is whether a call fails, not the type of a value.
CALLS: tuple[str, ...] = (
    '$t = [Math]::Sqrt(36); Write-Output (,$t); Write-Output $t',
    'foreach ($a in 0, 1, -1, 2147483647, -2147483648, 9223372036854775807, -9223372036854775808, 0.25, -0.25, 1e308, -1e308, 4.9e-324, 79228162514264337593543950335d, -79228162514264337593543950335d, 0.0000000000000000000000000001d, [double]::NaN, [double]::PositiveInfinity, [double]::NegativeInfinity, [byte]255, [sbyte]-128, [int16]-32768, [uint16]65535, [uint32]4294967295, [uint64]18446744073709551615, [single]3.4e38, [single]-1) { Write-Output $a.GetType().FullName; Write-Output (,[Math]::Sqrt($a)) }',
    '$t = [array]::Reverse((1, 2, 3, 4)); Write-Output ($null -eq $t)',
    "foreach ($l in @(@(), @(1), @($null), (,1), (1, 'a', $null, @(2, 3)))) { Write-Output $l.GetType().FullName; [array]::Reverse($l) }; Write-Output 'after'",
    'foreach ($a in 0, -1, 2147483647, -2147483648) { Write-Output $a.GetType().FullName; Write-Output (,$a.GetHashCode()) }',
    '$types = foreach ($i in 1..2000) { (Get-Random).GetType().FullName }; Write-Output ($types | Sort-Object -Unique)',
    '$t = (Get-Random).GetHashCode(); Write-Output $t.GetType().FullName',
    "$PSDefaultParameterValues = @{ 'Get-Random:Maximum' = 0 }; $t = Get-Random; Write-Output ($null -eq $t)",
    "'a', 1, $null, @(1, 2), (New-Object Object) | Out-Null; Write-Output 'after'",
    "try { $null = Get-Process; Write-Output 'ok' } catch { Write-Output 'caught' }",
    'foreach ($n in 0, 1, 2147483647) { Write-Output $n.GetType().FullName; $t = 1, 2, 3 | Select-Object -First $n; Write-Output (,$t) }',
    "foreach ($a in 'a', 1) { Write-Output $a.GetType().FullName; Write-Host $a }; Write-Host; Write-Output 'after'",
)

#: The anchors of `test.lib.scripts.ps1.dispatch.ANCHORS` as 5.1 runs them, one row each. What each
#: wrote is recorded in `test.lib.scripts.ps1.test_dispatch.DISPATCH_TRANSCRIPTS`, which the model
#: has to reproduce, and a test there keeps these rows the ones the model renders. Every row
#: writes nothing but `Write-Host` of a literal, and fails nothing but a cast or a `throw`.
DISPATCH: tuple[str, ...] = (
    inspect.cleandoc("""
        $p = @('a')
        $null = [int]$p[0]; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        foreach ($i in 1, 2) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } finally { Write-Host 'fin' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { throw 'x' } catch { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { Write-Host 't' } finally { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { try { throw 'x' } finally { $null = [int]$p[0]; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $null, 'a')
        trap { $null = [int]$p[0]; Write-Host 'trest'; continue }; $null = [int]$p[2]; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        $null = $($null = [int]$p[0]; Write-Host 'rest'); Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        try { throw 'x' } catch { if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { try { $null = [int]$p[0] } finally { }; Write-Host 'rest' } finally { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { foreach ($i in 1, 2) { $null = [int]$p[0]; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { throw 'x' } catch { try { throw 'x' } finally { $null = [int]$p[0]; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        trap { Write-Host 't'; $null = [int]$p[0]; continue }; try { throw 'x' } catch [System.IO.IOException] { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.InvalidCastException] { Write-Host 'i' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.Exception] { Write-Host 'e' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.InvalidCastException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.IO.IOException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; try { f1; Write-Host 't' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; try { throw 'x' } catch { f1; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; trap { Write-Host 't'; continue }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { throw 'x' } catch { & { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { try { return } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        foreach ($i in 1, 2) { try { try { continue } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'm' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        try { try { exit } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        function f1 { try { try { return } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'tail' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @('a')
        $ErrorActionPreference = 'Stop'; $null = [int]$p[0]; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        $null = [int]$p[0]; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        foreach ($i in 1, 2) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } finally { Write-Host 'fin' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { throw 'x' } catch { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { Write-Host 't' } finally { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { try { throw 'x' } finally { $null = [int]$p[0]; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        $null = $($null = [int]$p[0]; Write-Host 'rest'); Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        try { throw 'x' } catch { if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { try { $null = [int]$p[0] } finally { }; Write-Host 'rest' } finally { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { foreach ($i in 1, 2) { $null = [int]$p[0]; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { throw 'x' } catch { try { throw 'x' } finally { $null = [int]$p[0]; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.InvalidCastException] { Write-Host 'i' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.Exception] { Write-Host 'e' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.InvalidCastException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.IO.IOException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; try { f1; Write-Host 't' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; try { throw 'x' } catch { f1; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; trap { Write-Host 't'; continue }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { throw 'x' } catch { & { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { try { return } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        foreach ($i in 1, 2) { try { try { continue } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'm' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        try { try { exit } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        function f1 { try { try { return } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'tail' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        $ErrorActionPreference = 'Stop'; $null = [int]$p[0]; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        $null = [int]$p[0]; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        foreach ($i in 1, 2) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } finally { Write-Host 'fin' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { throw 'x' } catch { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { Write-Host 't' } finally { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { try { throw 'x' } finally { $null = [int]$p[0]; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $null, 'a')
        trap { $null = [int]$p[0]; Write-Host 'trest'; continue }; $null = [int]$p[2]; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        $null = $($null = [int]$p[0]; Write-Host 'rest'); Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        try { throw 'x' } catch { if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { try { $null = [int]$p[0] } finally { }; Write-Host 'rest' } finally { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { foreach ($i in 1, 2) { $null = [int]$p[0]; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { throw 'x' } catch { try { throw 'x' } finally { $null = [int]$p[0]; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        trap { Write-Host 't'; $null = [int]$p[0]; continue }; try { throw 'x' } catch [System.IO.IOException] { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.InvalidCastException] { Write-Host 'i' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.Exception] { Write-Host 'e' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.InvalidCastException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.InvalidCastException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { $null = [int]$p[0]; Write-Host 'rest' } catch [System.IO.IOException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; continue }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't'; continue }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; break }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't'; break }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't' }; $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a', $true)
        trap [System.IO.IOException] { Write-Host 't' }; if ($p[1]) { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; try { f1; Write-Host 't' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; try { throw 'x' } catch { f1; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        function f1 { $null = [int]$p[0]; Write-Host 'rest' }; trap { Write-Host 't'; continue }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { throw 'x' } catch { & { $null = [int]$p[0]; Write-Host 'rest' }; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { try { return } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        foreach ($i in 1, 2) { try { try { continue } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'm' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        try { try { exit } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        function f1 { try { try { return } finally { Write-Host 'f'; $null = [int]$p[0] } } catch { }; Write-Host 'tail' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        $ErrorActionPreference = 'Stop'; $null = [int]$p[0]; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $p = @()
        throw 'x'; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        foreach ($i in 1, 2) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x'; Write-Host 'rest' } finally { Write-Host 'fin' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x' } catch { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { Write-Host 't' } finally { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { try { throw 'x' } finally { throw 'x'; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $null, 'a')
        trap { throw 'x'; Write-Host 'trest'; continue }; $null = [int]$p[2]; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        $null = $(throw 'x'; Write-Host 'rest'); Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        try { throw 'x' } catch { if ($p[1]) { throw 'x'; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { try { throw 'x' } finally { }; Write-Host 'rest' } finally { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { foreach ($i in 1, 2) { throw 'x'; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x' } catch { try { throw 'x' } finally { throw 'x'; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        trap { Write-Host 't'; throw 'x'; continue }; try { throw 'x' } catch [System.IO.IOException] { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.InvalidCastException] { Write-Host 'i' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.Exception] { Write-Host 'e' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.InvalidCastException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.IO.IOException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; try { f1; Write-Host 't' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; try { throw 'x' } catch { f1; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; trap { Write-Host 't'; continue }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { throw 'x' } catch { & { throw 'x'; Write-Host 'rest' }; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { try { return } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        foreach ($i in 1, 2) { try { try { continue } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'm' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        try { try { exit } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        function f1 { try { try { return } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'tail' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $p = @()
        $ErrorActionPreference = 'Stop'; throw 'x'; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        throw 'x'; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        foreach ($i in 1, 2) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } finally { Write-Host 'fin' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x' } catch { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { Write-Host 't' } finally { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { try { throw 'x' } finally { throw 'x'; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        $null = $(throw 'x'; Write-Host 'rest'); Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        try { throw 'x' } catch { if ($p[1]) { throw 'x'; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { try { throw 'x' } finally { }; Write-Host 'rest' } finally { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { foreach ($i in 1, 2) { throw 'x'; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x' } catch { try { throw 'x' } finally { throw 'x'; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.InvalidCastException] { Write-Host 'i' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.Exception] { Write-Host 'e' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.InvalidCastException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.IO.IOException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; try { f1; Write-Host 't' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; try { throw 'x' } catch { f1; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; trap { Write-Host 't'; continue }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { throw 'x' } catch { & { throw 'x'; Write-Host 'rest' }; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { try { return } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        foreach ($i in 1, 2) { try { try { continue } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'm' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        try { try { exit } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        function f1 { try { try { return } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'tail' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @()
        $ErrorActionPreference = 'Stop'; throw 'x'; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        throw 'x'; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        foreach ($i in 1, 2) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } finally { Write-Host 'fin' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x' } catch { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { Write-Host 't' } finally { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { try { throw 'x' } finally { throw 'x'; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $null, 'a')
        trap { throw 'x'; Write-Host 'trest'; continue }; $null = [int]$p[2]; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        $null = $(throw 'x'; Write-Host 'rest'); Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        try { throw 'x' } catch { if ($p[1]) { throw 'x'; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { try { throw 'x' } finally { }; Write-Host 'rest' } finally { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { foreach ($i in 1, 2) { throw 'x'; Write-Host 'rest' } } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x' } catch { try { throw 'x' } finally { throw 'x'; Write-Host 'rest' } }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        trap { Write-Host 't'; throw 'x'; continue }; try { throw 'x' } catch [System.IO.IOException] { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.InvalidCastException] { Write-Host 'i' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'r' } catch [System.Exception] { Write-Host 'e' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.Management.Automation.RuntimeException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.Management.Automation.RuntimeException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.InvalidCastException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.InvalidCastException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.InvalidCastException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x'; Write-Host 'rest' } catch [System.IO.IOException] { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; continue }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't'; continue }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't'; break }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't'; break }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        if ($p[1]) { trap [System.IO.IOException] { Write-Host 't' }; throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @($null, $true)
        trap [System.IO.IOException] { Write-Host 't' }; if ($p[1]) { throw 'x'; Write-Host 'rest' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; try { f1; Write-Host 't' } catch { Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; try { throw 'x' } catch { f1; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        function f1 { throw 'x'; Write-Host 'rest' }; trap { Write-Host 't'; continue }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { throw 'x' } catch { & { throw 'x'; Write-Host 'rest' }; Write-Host 'c' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { try { return } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        foreach ($i in 1, 2) { try { try { continue } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'm' }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        try { try { exit } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        function f1 { try { try { return } finally { Write-Host 'f'; throw 'x' } } catch { }; Write-Host 'tail' }; f1; Write-Host 'after'
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @()
        $ErrorActionPreference = 'Stop'; throw 'x'; Write-Host 'rest'
    """),
    inspect.cleandoc("""
        $p = @('a')
        $v1 = 'one'; $v1 = [int]$p[0]; Write-Host $v1
    """),
    inspect.cleandoc("""
        $p = @('a')
        trap { continue }; $v1 = 'one'; $v1 = [int]$p[0]; throw 'x'; Write-Host $v1
    """),
    inspect.cleandoc("""
        $p = @('a')
        function f1 { $v1 = 'one'; $v1 = [int]$p[0]; Write-Host $v1 }; f1; Write-Host $v1
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        $v1 = 'one'; $v1 = [int]$p[0]; Write-Host $v1
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        trap { continue }; $v1 = 'one'; $v1 = [int]$p[0]; throw 'x'; Write-Host $v1
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'SilentlyContinue'
        $p = @('a')
        function f1 { $v1 = 'one'; $v1 = [int]$p[0]; Write-Host $v1 }; f1; Write-Host $v1
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        $v1 = 'one'; $v1 = [int]$p[0]; Write-Host $v1
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        trap { continue }; $v1 = 'one'; $v1 = [int]$p[0]; throw 'x'; Write-Host $v1
    """),
    inspect.cleandoc("""
        $ErrorActionPreference = 'Stop'
        $p = @('a')
        function f1 { $v1 = 'one'; $v1 = [int]$p[0]; Write-Host $v1 }; f1; Write-Host $v1
    """),
)

#: The corruption ledger's beliefs about what 5.1 reads as a command name. A name runs to
#: whitespace, which is why a keyword joined to more text is not a keyword, a path is not split at
#: its punctuation, and a `catch` joined to its type filter is neither. Every belief here is settled
#: by which tokens 5.1 flags as a command name, so none of these is run.
NAMES: tuple[str, ...] = (
    R'.\a.ps1',
    R'. .\a.ps1',
    'Copy-Item . dest',
    'Test-Path .',
    'Get-ChildItem . -Recurse',
    'Copy-Item .. dest',
    R'C:\x\y.exe',
    'Exit-PSSession',
    'Break-Glass',
    'Return-Value',
    'exit 1',
    'openssl enc -d -a -in x',
    'foo.exe -noprofile -file x',
    'try{foo}catch[System.Exception]{bar}',
    'try{foo}catch [System.Exception]{bar}',
    'try{foo}catch{bar}',
    'Get-Content < in.txt > out.txt',
    'Get-Content < in.txt',
    '% { Write-Host 1 }',
    'ForEach-Object { Write-Host 1 }',
)


#: The operand values the shipped operator grid was captured from, as they stood when the domain's
#: `_SPANNED` was measured. Written here rather than read out of the resource on purpose: it is what
#: makes a regeneration of the grid fail loudly instead of leaving that measurement quietly stale.
#:
#: The measurement is a differential and no test can re-run it. The whole grid was captured a second
#: time with the extremes these values are missing, and the cells that moved are `GRID_WITNESS_GAPS`
#: below; the types no moved cell blames are the ones a cell may be read as a fact over.
#:
#: Re-measured when the grid was recaptured. The differential was run twice: once with every type
#: widened, which moves 153 of the 9024 cells and blames only `Single`, `Decimal`, `Int64` and
#: `Char`, and once with **only** the spanned types widened — `[byte]128`, `[uint16]32768`,
#: `[uint32]2147483648`, `[uint64]9223372036854775808`, and five more Doubles including the
#: magnitudes either side of the width changes — which moves **nothing at all**. The second is the
#: one that justifies the span: a cell over a spanned operand is what it was however hard the
#: witnesses for that operand are pushed.
GRID_WITNESSES: dict[str, tuple[str, ...]] = {
    'System.Byte'     : ('[byte]0', '[byte]1', '[byte]255'),
    'System.SByte'    : ('[sbyte]0', '[sbyte]1', '[sbyte]-128', '[sbyte]127'),
    'System.Int16'    : ('[int16]0', '[int16]1', '[int16]-32768', '[int16]32767'),
    'System.UInt16'   : ('[uint16]0', '[uint16]1', '[uint16]65535'),
    'System.Int32'    : ('0', '1', '-1', '2147483647', '-2147483648'),
    'System.UInt32'   : ('[uint32]0', '[uint32]1', '[uint32]4294967295'),
    'System.Int64'    : ('0L', '1L', '-1L', '9223372036854775807L'),
    'System.UInt64'   : ('[uint64]0', '[uint64]1', '[uint64]18446744073709551615'),
    'System.Single'   : ('[single]0', '[single]1.5', '[single]-1.5'),
    'System.Double'   : ('0.0', '1.5', '-1.5', '3000000000.0', '5000000000.0',
                         '[double]::MaxValue'),
    'System.Decimal'  : ('0d', '1.5d', '-1.5d', '[decimal]::MaxValue'),
    'System.String'   : ("''", "'abc'", "'5'", "'0xabc'", "'-2'"),
    'System.Char'     : ('[char]65', '[char]0', '[char]48'),
    'System.Boolean'  : ('$true', '$false'),
    'System.Object[]' : ('@()', '@(5)', ',@(1, 2)', '@(@(1, 2), @(3, 4))', '@(1, 2)',
                         "@('a', 'b')", '@(10, 20, 30)'),
    'System.Void'     : ('$null',),
}


#: The operand types the witnesses above do not reach every outcome of, each with one cell that
#: proves it: the operator, the two operand types, what the shipped grid records, and what the type
#: really produces there. The second half is measured — the same capture again, with
#: `[int64]::MinValue`, `[single]::MaxValue` and `::MinValue`, `[decimal]::MinValue`, `[char]65535`,
#: six more strings and three more collections added — and 390 of the 4096 binary cells moved in
#: all, 93 of them by gaining a throw the resource says cannot happen. Every one of the 390 carries
#: an operand named here, and no other type is named by one.
#:
#: `System.String` is the one the type ledger already had from the other side: `Byte + String`
#: records `Int32`, and `1 + '2147483648'` is measured an `Int64` in `TYPES`.
#:
#: The recorded half of each row is a ratchet on the shipped resource; the produced half is what a
#: regeneration would have to reproduce, and until one happens it is what the resource is wrong by.
GRID_WITNESS_GAPS: dict[str, tuple[str, str, str, tuple[str, ...], tuple[str, ...]]] = {
    'System.String': (
        '+', 'System.Byte', 'System.String',
        ('System.Int32', 'throw'),
        ('System.Decimal', 'System.Double', 'System.Int32', 'System.Int64', 'throw'),
    ),
    'System.Int64': (
        '-', 'System.Byte', 'System.Int64',
        ('System.Int64',),
        ('System.Double', 'System.Int64'),
    ),
    'System.Char': (
        '*', 'System.UInt16', 'System.Char',
        ('System.Int32',),
        ('System.Double', 'System.Int32'),
    ),
    'System.Decimal': (
        '-', 'System.Byte', 'System.Decimal',
        ('System.Decimal',),
        ('System.Decimal', 'throw'),
    ),
    'System.Single': (
        '-band', 'System.Byte', 'System.Single',
        ('System.Int64', 'System.UInt64'),
        ('System.Int64', 'System.UInt64', 'throw'),
    ),
}


#: The operand types the re-measurement found complete and the value domain still does not read a
#: cell over. `Object[]` is the whole set, and it is here rather than among the gaps because it is
#: not one: widening the collection row on its own — `@($null)`, `@(1)`, `@(0)`, `@(1, 'a')` and a
#: collection holding an empty one — moves not a single cell of the shipped grid. What convicted it
#: before was `[int] @(...)` reporting an Int32 beside its throw, and that Int32 was `$null`'s: an
#: empty collection reached the capture as `$null` until the witness was built to survive.
#:
#: Reading it would be a change to what the deobfuscator folds rather than to what is recorded here,
#: so it is deferred with the evidence rather than taken along with the recapture. Two ratchets say
#: what it would cost to look at: the measured-operation count and the throw-carrying count in
#: `test_value_facts` both move when `Object[]` joins `values._SPANNED`.
GRID_COMPLETE_BUT_UNREAD: frozenset[str] = frozenset({'System.Object[]'})


#: Every table whose entries a real host may be asked to *run*, in one place, so that the set the
#: execution rule is written about and the set handed to a host cannot come apart: a table added to
#: one and not the other is either runnable but never measured, or listed and refused at run time.
_EXECUTABLE: tuple[str, ...] = (*BEHAVIOURS, *CALLS, *CLAIMS, *DISPATCH, *TABLES, *TYPES)


def executable() -> frozenset[str]:
    """
    Every script a real PowerShell host may be asked to run.
    """
    return frozenset(_EXECUTABLE)


def oracle_corpus() -> tuple[str, ...]:
    """
    Everything that may be handed to a 5.1 host, deduplicated and in a stable order.
    """
    seen: dict[str, None] = {}
    for source in (
        *SNIPPETS.values(),
        *PROBES,
        *BOUNDARIES,
        *SPELLINGS,
        *_EXECUTABLE,
        *NAMES,
    ):
        seen.setdefault(source, None)
    return tuple(seen)
