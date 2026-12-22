# IDA Pro parity audit

SysV x86-64 memory-class returns now recover through hidden buffers
at entry and at proven local or forwarded call destinations. Shifted
stack arguments, split vector copies and pushed arguments have compiled
O0/O2 coverage. The estimate is 61.92%.

Win64 register records now support unaligned packed fields. Small
record call results retain their integer bit representation when spilled.
O0/O2 compiled fixtures cover packed integer and floating fields.
The estimate is 59.17%.

Win64 packed records of three, five and seven bytes now use indirect
argument and return classification. Split frame stores can be combined
to reconstruct packed fields. O0/O2 caller fixtures pass. The estimate
is 59.12%.

Win64 hidden return buffers now recover at calls to proven local or
forwarded destinations. Stack-pointer aliases in registers are tracked
through copies. Cross-compiled caller fixtures cover mixed scalar fields.
The estimate is 59.07%.

Win64 functions returning memory-class records now expose a local result
and shift incoming arguments past the hidden return buffer. O0/O2
compiled fixtures cover conditional, mixed and copied results. The estimate
is 58.97%.

Win64 large records now recover through incoming pointers and proven
caller-local copies. Cross-compiled O0/O2 tests cover mutation and
register- and stack-passed arguments. The estimate is 58.87%.

Win64 call sites now reconstruct small records in positional integer
registers and outgoing stack slots. O0/O2 cross-compiled callers pass
recompiled behavior checks for integer, nested and floating fields.
The provisional estimate is 58.77%.

Win64 small-record entry and return recovery now handles integer and mixed
scalar fields, including packed stack arguments. O0/O2 cross-compiled
fixtures pass after recompilation of the recovered C. The estimate is 58.72%.

SysV float pairs sharing an SSE register now recover both scalar lanes
at entry and at calls. MOVSHDUP, SHUFPS and low-lane unpacking support
the compiled O0/O2 fixtures. Scalar floating temporaries retain their
types. Rust tests and the strict corpus passed. The estimate is 58.62%.

SysV records with integer and float fields sharing an eightbyte now
use the INTEGER register class with bit-preserving field conversion.
Compiled O0/O2 tests cover both field orders in entries, returns and
calls. Scalar float conversion from packed registers was also corrected.
The Rust tests and strict corpus passed. The estimate is 58.57%.

SysV call recovery now reconstructs stack-passed records and records
spilled after register exhaustion when their scalar stores are known.
Unambiguous 128-bit stack copies are split into proven scalar pieces.
O0/O2 caller fixtures, all Rust tests and the strict corpus passed.
The weighted estimate is 58.52%.

Current weighted estimate is 61.92%, with 3.08 points remaining. The dated work below retains its earlier estimates.


SysV stack-argument recovery now expands fixed-size multidimensional
arrays and arrays of nested records into member paths. Expansion is
bounded to limit work on large debug layouts. O0/O2 compiled fixtures,
Rust tests and the strict corpus passed. Flexible arrays and bitfields
remain unsupported in this mapping. The weighted estimate remains 58.37%.

The x86-64 SSE2 unsigned 64-bit to double conversion idiom now renders
as a typed conversion when the instruction sequence, immutable bias
constants and register uses match. Recompiled O2 fixtures cover standalone
and combined expressions through UINT64_MAX. Rust tests and the strict
corpus passed. Other vector conversion patterns remain unverified.
The weighted estimate remains 58.37%.

SysV entry recovery now handles stack-passed scalar-member records,
including nested records and aggregates moved to the stack after register
exhaustion. The register allocation preserves registers for later arguments.
O0/O2 compiled fixtures, all Rust tests and the strict corpus passed.
Bitfields, unions and unsupported register classifications remain
outside this mapping. Fixed-size stack arrays have separate coverage.
The weighted estimate remains 58.37%.

Declared SysV AMD64 aggregate arguments now map integer and SSE fields
to their independent incoming register banks. Packed integer stack
copies can supply narrower reads within a locally observed store.
Recompiled O0/O2 fixtures cover integer and mixed argument layouts.
The Rust tests and strict corpus passed. The estimate remains 58.37%.
Stack-passed aggregates and mixed fields sharing an eightbyte remain
unsupported by this argument mapping. The SSE2 unsigned-to-double
idiom has separate coverage.

SysV return recovery now supports two float fields sharing an eightbyte.
INSERTPS and PINSRD lane tracking and bit-preserving stack copies support
reconstruction of packed values. O0/O2 float arithmetic and bit-pattern
fixtures recompile and pass. The strict corpus passed. The estimate
remains 58.37%.

Declared SysV AMD64 flat records now reconstruct scalar SSE and mixed
integer/SSE returns when floating fields occupy distinct eightbytes.
The O0/O2 fixture recompiles double pairs and both mixed field orders.
Shared floating eightbytes and nested mixed records remain unsupported.
The strict corpus passed. The estimate remains 58.37%.

Declared SysV AMD64 integer aggregates up to two eightbytes now return
structured values in recovered C. Unaligned and floating fields remain
excluded. Wide stack loads can reconstruct adjacent known local slots.
Recompiled O0/O2 pair and packed-field fixtures passed with the strict suite.
The estimate remains 58.37%.

Formatting now uses missing integer parameter fallback types when
rendering matching-width unsigned modular arithmetic. A range fixture
checks recovered behavior under UBSan on ARM64 and x86-64. Pointer types
are excluded from the formatting fallback. The strict corpus passed.
The estimate remains 58.37%.

Ordered comparisons against nontrivial constants now contribute scalar
signedness evidence. Signed zero tests suppress conflicting unsigned range
hints. Rendering casts matching-width integer operands before modular
arithmetic under unsigned casts. Unit tests cover width and type guards.
The strict corpus passed. The estimate remains 58.37%.

Full-width unsigned multiplication now supplies operand signedness
evidence for scalar parameters. Signed high products remain distinct.
Recompiled ARM64 and x86-64 fixtures check high-half values and signatures.
The strict corpus passed. The estimate remains 58.37%.

Shrink-wrapped x86 frame setup now preserves prologue state through
subsequent register saves. Nested loop recovery with breaks and continues
recompiles and matches reference behavior on ARM64 and x86-64 at O0/O1/O2
for sampled inputs. The strict corpus passed. The estimate remains 58.37%.

Signed byte and halfword load evidence now follows block-specific pointer
origins across calls in callee-saved registers. Ambiguous origins remain
unresolved. ARM64 and x86-64 O0/O2 fixtures and the strict corpus passed.
The weighted estimate remains 58.37%.

Pointer provenance now survives calls in ABI callee-saved registers.
Unsigned pointee evidence is mapped back to the argument through
block-specific origins, with conflicting origins discarded. A compiled
conditional-call fixture checks ARM64 and x86-64 at O0 and O2. All Rust
tests and the strict corpus passed. The weighted estimate remains 58.37%.

The scale benchmark now measures Lens-only peak memory in an isolated
worker. On this ARM64 macOS machine, a synthetic stripped leaf workload
recovered 50,001 functions in 0.415 seconds
with 84,148,224 bytes peak RSS. The mixed loop and branch
workload recovered 5,001 functions in 0.158 seconds
with 36,945,920 bytes peak RSS. These generated workloads
leave real large programs and complex control flow unverified. Run
`python3 benchmarks/scale/run.py --stripped --workload mixed` to repeat.
The weighted estimate remains 58.37%.


Compatible local and callee field observations can now be combined for a
directly forwarded record pointer. Overlapping or differently typed fields
leave the local layout unchanged. The indexed-record corpus recompiles
mixed-field wrappers on ARM64 and x86-64 at O0/O2. The weighted estimate
remains unchanged.

Direct-callee summaries now carry inferred record layouts and their
dependencies into forwarding wrappers. Recompiled indexed-record fixtures
check the shared layout on ARM64 and x86-64 at O0/O2. Conflicting summaries
remain unpropagated. The weighted estimate remains unchanged.

Scalar argument and return summaries now support direct tail calls and
floating values passed by value. ARM64 and x86-64 O0/O2 wrappers are
recompiled and executed in the callee-forwarding fixture. Inferred
signatures remain heuristic when declarations are unavailable.
The weighted estimate remains unchanged.

Direct-callee summaries now carry scalar-pointer argument evidence through
forwarders and select floating return registers for ARM64 and x86-64.
Scalar return analysis allows calls before a later floating result write.
ARM64 entry argument scanning now includes common memory operations.
An O0/O2 fixture recompiles and executes float and double wrappers.
The installed IDA Free executable refused batch export for lack of a
valid license, so direct comparison remains unverified. The weighted
estimate remains unchanged.

Constant recovery now uses a bounded forward dataflow analysis across
chains and loops. Facts survive joins only when reachable predecessors
agree. Calls and memory writes invalidate facts conservatively. A unit
regression checks a loop invariant alongside a changing induction value.
The weighted estimate remains unchanged pending broader reassessment.

Constant propagation at control-flow merges now handles multiple values
and loop headers when every predecessor establishes the same literal.
Conflicting back-edge values remain unpropagated. A Rust regression
checks both cases. The weighted estimate remains unchanged.

ARM64 MADD, MSUB and MNEG now retain destination-width modular
arithmetic in recovered expressions. A compiled fixture checks 32-bit
and 64-bit results against boundary values. The weighted estimate remains
unchanged pending a broader capability reassessment.

Reverse indexed record traversal now recognizes negated scaled indices,
including x86 LEA factoring. AArch64 MNEG preserves destination-width
arithmetic in the lifted expression. Recompiled ARM64 and x86-64 O0/O2
fixtures check reverse traversal. These targeted fixes leave the weighted
rating unchanged.

Indexed records now recognize pointer-valued fields when a loaded field
is subsequently dereferenced. ARM64 and x86-64 O0/O2 fixtures recompile
and execute the recovered code. The pointee remains generic without
further layout evidence. This targeted improvement leaves the overall
rating unchanged pending a broader capability reassessment.

Indexed record fixtures now also exercise O0 stack-spilled arguments on
ARM64 and x86-64. Pointer-return expressions receive an explicit cast
when needed to produce valid C. A residual return register can still
make an inferred return signature ambiguous. The targeted checks leave
the overall subjective rating unchanged.

## Indexed record arrays

Stripped record inference now combines fixed member offsets with a
consistent scaled index stride. Recovered declarations and saved types retain
observed trailing stride padding. ARM64 and x86-64 O2 fixtures recompile
reads and writes and check mixed floating and signed fields. Conflicting
strides or overlapping accesses remain conservative. Signed 32-bit indices
are widened before address scaling, preserving negative offsets in LEA
patterns. Compiled fixtures exercise indices on both sides of the base.

## Read-only inferred record parameters

Inferred record pointers retain const qualification when the existing
read-only analysis finds no writes or escapes. Functions containing calls or
indirect jumps conservatively remain writable because forwarded arguments
may be implicit in lifted calls. ARM64 and x86-64 O0/O2 fixtures check reads,
writes and an escaping argument.

## ARM64 scalar widening conversions

Scalar SCVTF and UCVTF now establish floating return types. Low-lane
SSHLL/USHLL and their upper-half variants followed by scalar conversion
can recover signed or unsigned widening and shifts from scalar or full-vector
loads. Other vector expressions remain opaque. An Apple Silicon fixture recompiles recovered
functions and checks sign boundaries and shifts.

## Second-level pointee layouts

Distinct accesses behind a nested pointer can now establish another record
layout. Declarations and MCP saves preserve dependency order through both
pointer levels. Linked-record fixtures compile and execute recovered code on
ARM64 and x86-64 at O0/O2. Pointer expression rendering also preserves C
postfix precedence for nested loads. Matching-width signed casts and typed
floating loads preserve deeper field types. Recompiled fixtures exercise
negative and floating values. Ambiguous layouts remain generic pointers.

## Nested pointer fields

Pointer-width fields inside an inferred pointee record retain a generic
pointer type when subsequently dereferenced. ARM64 and x86-64 O0/O2
fixtures check linked access and MCP persistence. Floating nested fields
also receive recompiled boundary-value checks. The next pointee layout
remains unknown.

## Nested inferred records

Distinct, nonoverlapping accesses behind a proven pointer field can produce
a one-level pointee record. Saving the parent through MCP also saves its
dependent type in the same annotation update. ARM64 and x86-64 O0/O2 fixtures
check declarations, saved layouts and sampled recompiled behavior. Matching-width signed casts also preserve signed nested integer fields.
Ambiguous homogeneous contiguous accesses remain generic pointers.

## Cross-block pointer provenance

Record inference tracks argument addresses and pointer-width loads through
register copies and control-flow joins. Calls discard volatile registers and
conflicting origins are dropped. Unique entry-block stack spills also retain
pointer provenance. An ARM64 and x86-64 fixture checks pointer fields after
a conditional call at O0 and O2. More general stack writes and ambiguous
spills remain unsupported. This targeted improvement leaves the overall
subjective rating unchanged.

## Menu action icons

Workspace menus now distinguish pointer, table, array, data, hex,
debugging, breakpoint, graph, plugin and text actions. Updated light and
dark macOS previews were inspected. Native menu styling is controlled
by the operating system. The README table is checked against this audit
with `python3 scripts/parity-score.py --check-readme`.

## Pointer-valued inferred fields

Stripped record inference recognizes pointer-width fields that are
subsequently dereferenced, retaining them as generic pointer fields.
Compiler fixtures verify recovered C behavior and agent save/reload on
ARM64 and x86-64 at O0 and O2. The pointed-to record type remains unknown.

## Floating-point inferred records

Stripped record inference preserves floating storage views alongside integer
fields. AArch64 integer-to-floating conversions now reinterpret SIMD-loaded
integer bits before converting. A compiled fixture checks ARM64 and x86-64
at O0 and O2 and executes the recovered C on sampled values. Register-bank
evidence remains heuristic, particularly when data is reinterpreted.

## Packed inferred records

Stripped-code record inference now retains fixed unaligned fields and
renders a packed declaration when required. Agent-saved layouts preserve
the same packing. A compiler-generated fixture checks offsets and saved
types on ARM64 and x86-64 at O0 and O2. Packing remains an inference
from observed accesses, and unobserved trailing fields are unknown.

## x86 extended vector registers

AVX-512 vector registers 16–31 and mask registers now retain distinct
identities. Packed arithmetic records merging and zeroing masks by lane
width. Masked packed moves and arithmetic memory inputs preserve conditional
lane accesses through explicit load/store helpers. Broadcast memory operands
now retain a single scalar access, conditional on a nonzero mask when
applicable. Scalar move and arithmetic masks select the low element,
including conditional scalar memory access. Upper-lane and exception behavior
remain incomplete. Decoded instruction
regressions check register identities, both mask modes and memory helpers.

## Additional RISC-V decompiler verification

RV64 word arithmetic and shifts now sign-extend their 32-bit results to
the full register width. The decoder also handles Zbb `sext.b`, `sext.h`
and `zext.h` when the bundled Capstone cannot decode them. The executable
boundary checks live in `benchmarks/decomp/riscv_words.py` and run in the
strict corpus. These targeted fixes do not establish a new overall parity
rating on their own.

Zbb leading-zero, trailing-zero and population counts now decode when
Capstone lacks support. The decompiler uses width-specific operations and
preserves the defined result for zero inputs. The executable fixture checks
RV32, RV64 and RV64 word forms across zero and high-bit boundaries.

Zbs single-bit operations now decode and use XLEN-wide masks with masked
shift counts. The executable fixture checks register and immediate forms
for set, clear, invert and extract on RV32 and RV64.

Zba scaled addition now preserves operand order and zero-extends the
word operand for RV64 unsigned-word forms. The decoder also handles
these instructions and `slli.uw` when Capstone cannot decode them.
The executable fixture covers high-bit values and shifts through 63.

The native Assistant menu now groups function-specific assistants in a
submenu alongside the panel and settings. Live MCP launch testing exposed
an issue opening workspace submenus programmatically. The menu state is
now set before rendering the submenu button. The launch, window-control
and window-discovery smoke tests passed on macOS, as did 334 Rust tests.
Native menu appearance still needs direct visual review.

DWARF stack locations also accept constant addition and subtraction
expressed with separate arithmetic operations. Unit tests cover signed
offsets and reject dereference expressions. All 334 Rust tests passed.

Optimized x86 DWARF frame locations now use the same instruction-range
checks as CodeView before assigning a stack-slot name. Source locals that
resemble generated temporaries or arguments receive a distinct display name.
The optimized DWARF fixture checks a variable moving from stack to register
and checks for duplicate declarations. The CodeView and ARM64/x86-64 local
smoke tests and 335 Rust tests passed.

A live workspace menu capture was reviewed in light mode. The menu and
Export submenu were readable in the captured window. The launch smoke
test can save a capture with `--capture`. Opening raw bytes as a program
now preserves the Hex to Code tool's closed state.

Agent-opened workspace menus now remain selected across hover and layout
passes until a click, key press or agent close request. This prevents
focus-generated pointer movement from switching the requested menu.
Two consecutive live launch smoke runs and 335 Rust tests passed.

DWARF variable locations now intersect enclosing lexical and inline
address ranges. The MCP variable view filters locals by those ranges.
On x86 frame-pointer functions, the decompiler also checks scoped
frame and CFA locations before naming a stack slot. The compiled
lexical-scope fixture, DWARF/CodeView smoke tests and 335 Rust tests passed.

DWARF entry-register values are now reported separately from current
register locations in the debug-variable inspector and MCP. A synthetic
ELF fixture verifies the distinction, and the parser rejects unsupported
entry expressions. All 336 Rust tests passed.

## Debug signatures for direct and tail calls

x86 direct and tail calls now resolve debug prototypes by target address. A
two-translation-unit fixture checks same-named local functions with
different integer and floating signatures in both link orders.
This targeted correction leaves the overall rating unchanged.

## ARM64 exclusive retry loops

Paired exclusive loads and stores now use an atomic
compare-exchange, retaining the retry status. A control-flow pass carries
a unique reservation across blocks and discards ambiguous paths and calls. Compiled fixtures cover
four widths and acquire/release combinations. This models value-based
comparison and cannot detect an intervening write of the same value.
Unmatched stores retain an explicit architecture-specific helper.
A branching fixture checks cross-block reservations. Explicit CLREX and
consumed reservations produce a failed store status without a write, including
across blocks. Fixtures also check ambiguous merges. Concurrent behavior
remains unverified.

## Multiple variant members

Tagged DWARF variants can retain multiple fixed-offset, nonoverlapping
members in a packed nested view. The importer rejects overlapping members,
bit-fields and dynamic locations. Synthetic DWARF tests cover member offsets
and overlap rejection. The overall estimate remains unchanged.

## Offset variant payloads

DWARF tagged records retain fixed-offset variant payloads using padded
union views. Bounds are checked against the declared record size.
Synthetic DWARF tests cover nonzero offsets and rejected overflow of the
record extent. This targeted change leaves the overall estimate unchanged.

## C11 atomic types

C11 atomic scalar and pointer types retain their spelling in debug
layouts and resolve through the type database and scalar inference.
The layout fallback assumes the underlying representation for supported
scalar widths through 64 bits. Other atomic layouts need explicit
target-specific information. A compiler-generated DWARF fixture checks
the imported field sizes and offsets.

## ARM64 paired compare-and-swap

CASP now reconstructs the paired values as a single atomic comparison,
preserving the observed pair on success and failure. Executable fixtures
cover both halves, 32- and 64-bit registers, and four ordering variants.
The big-endian path and concurrent behavior remain unverified.

## ARM64 atomic read-modify-write recovery

LSE compare-and-swap, exchange, add, set, clear, XOR and signed and
unsigned min/max now lift to
compiler atomic builtins with ordering preserved. Store aliases retain
their memory effects when the previous value is discarded. Recompiled
fixtures cover four widths and ordering variants. These single-threaded
checks do not validate concurrent memory ordering.

## ARM64 acquire and release access

ARM64 acquire loads and release stores now lift to compiler atomic
builtins with explicit ordering. Executable fixtures cover 8-, 16-, 32-
and 64-bit values. RCpc loads are represented with the stronger acquire
ordering. Concurrent ordering behavior has not been independently tested.

## Discriminators inside Rust payloads

DWARF import now retains a nonzero discriminator offset through a separate
union view. A compiler-generated `Option` containing a C-layout structure
with a nonzero integer field verifies the offset and variant layout at
optimization levels 0, 1 and 2. This does not cover dynamic locations.

## Wide division verification

x86 division now reconstructs the double-width dividend for nonstandard
high halves, with signed and unsigned casts through 128 bits. The executable
smoke test recompiles the output and checks quotient and remainder for
8-, 16-, 32- and 64-bit operands on nontrapping inputs. Trap behavior and
recovered parameter signatures remain unverified. This targeted improvement
does not independently justify changing the overall rating.

## Current worktree reassessment

Run `python3 scripts/parity-score.py` from the app directory to calculate
the weighted estimate from the table below. The script checks the weights
and rating ranges. Updating ratings requires reviewing capability evidence.

The provisional source-based estimate is **61.92%**, up 6.56 percentage points
from the 1.1.0 estimate. This uses the same seven weights. Category ratings
are reviewer judgments anchored to the earlier audit, with small increases
for the capabilities below. They are not measured IDA equivalence scores.

| Capability | Weight | Previous | Current | Contribution |
| --- | ---: | ---: | ---: | ---: |
| Formats and processors | 20% | 35.4% | 38.0% | 7.60 |
| Static analysis and navigation | 20% | 67.5% | 68.5% | 13.70 |
| Decompiler and type recovery | 20% | 67.8% | 89.00% | 17.80 |
| Types and debug information | 10% | 54.5% | 63.0% | 6.30 |
| Debugging and tracing | 10% | 57.7% | 57.7% | 5.77 |
| Workflow and interchange | 10% | 63.0% | 68.0% | 6.80 |
| Reliability and scale | 10% | 37.0% | 39.5% | 3.95 |
| Total | 100% | 55.36% | 61.92% | 61.92 |

The latest reassessment adds 0.75 decompiler category points and 0.50 formats and processors category points. ARM32 literal pools, PC-relative address formation, MOVT and VFP immediate moves support AAPCS32 format-driven argument recovery. ARM and Thumb soft- and hard-float cross-compiled fixtures passed at O0 and O2 when recompiled on the host. This adds 0.25 weighted points. Target machine code was not executed.

The latest reassessment adds 0.75 decompiler category points for Linux AArch64 variadic calls and format-aware tail calls. Cross-compiled O0 and O2 fixtures recompile and execute the recovered C on the host. Format strings misclassified as UTF-16 retain their addresses for recovery. This adds 0.15 weighted points. The Linux target machine code was not executed.

The latest reassessment adds 0.75 decompiler category points for Darwin ARM64 variadic calls. Lens recovers format-driven argument types from stack slots, including stores through frame aliases. Recompiled printf, snprintf, sscanf and swprintf fixtures passed at O0 and O2. This adds 0.15 weighted points. The stack convention applies to Darwin ARM64.

The latest reassessment adds 0.50 decompiler category points for wide printf and scanf family calls. Lens decodes target-width wide format strings and recovers variadic argument types. Recompiled SysV and Win64 swprintf and swscanf fixtures pass at O0 and O2. This adds 0.10 weighted points. Coverage for wide format recovery is currently limited to x86-64.

The latest reassessment adds 0.25 decompiler category points for stack-passed format strings on Win64. The decompiler resolves the format from a proven outgoing stack store and infers pointer types for string literals. Recompiled SysV and Win64 fortified printf and snprintf fixtures passed at O0 and O2. This adds 0.05 weighted points.

The latest reassessment adds 0.25 decompiler category points for fortified printf-family prototypes and format argument positions. SysV fortified print and buffer fixtures passed at O0 and O2, as did the ordinary Win64 printf fixtures. All 367 Rust tests and the strict corpus baseline comparison passed. This adds 0.05 weighted points. Win64 fortified buffer recovery is now covered by the stack-format fixtures.

The latest reassessment adds 0.50 formats and processors category points for PE exception-directory function discovery. Renamed sections and preservation of TLS hints are supported. Cross-compiled x86-64 and ARM64 images, Rust tests, the strict corpus and baseline comparison passed. This adds 0.10 weighted points.

The latest reassessment adds 0.50 reliability and scale category points for a CI baseline regression gate. It checks successful corpus runs, type and structural checks, signature recovery and discovery metrics by architecture and optimization. Four comparator tests and comparison against the saved report passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 types and debug information category points for entry-register values with constant offsets. The debug inspector and agent API preserve the offset and address width. Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 types and debug information category points for bounded DWARF constant-expression branches. Tests cover both branch outcomes, invalid instruction targets and loops. Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 types and debug information category points for additional DWARF integer operations and direct CFA locations. Tests cover signed division, unsigned modulus, comparisons, absolute value and invalid division. Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.25 decompiler category points for ARM64 signed bitfields assembled from masks and shifts. A bounded bit mapping verifies the expression against the declared field. ARM64 and x86-64 executable fixtures and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 decompiler category points for cross-byte signed bitfields through truncation and sign extension. A bounded bit mapping checks the cast chain. Optimized x86-64 named-field recovery and ARM64/x86-64 behavior fixtures passed, along with Rust tests and the strict corpus. ARM64 alternate expressions still lack named-field recovery. This adds 0.10 weighted points.

The latest reassessment adds 0.25 decompiler category points for signed bitfield extraction through same-width unsigned casts. Optimized x86-64 named-field recovery and ARM64/x86-64 executable behavior fixtures passed, along with Rust tests and the strict corpus. This adds 0.05 weighted points.

The latest reassessment adds 0.50 types and debug information category points for bounded, self-contained DWARF integer value expressions. Arithmetic, bitwise operations and shifts are evaluated with target-width wrapping. Runtime-dependent expressions remain unresolved. Unit tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 types and debug information category points for big-endian DWARF tagged bitfield payloads. Synthetic DWARF tests cover both byte orders and a decompiler regression checks big-endian extraction. Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 types and debug information category points for DWARF tagged payloads containing adjacent bitfields. A synthetic DWARF regression verifies shared-byte offsets and emitted declarations. Big-endian bitfield payloads remain unsupported. Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.25 decompiler category points for POSIX scanf allocation modifiers, including wide strings and scansets. SysV and Win64 O0/O2 fixtures verify pointer levels using a test implementation because macOS libc lacks %m. Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.25 decompiler category points for wide-character printf conversions and positional formats. SysV and Win64 O0/O2 executable fixtures, Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 decompiler category points for SysV register-passed nested records and fixed arrays with floating fields. Compiled O0/O2 argument and return fixtures, Rust tests and the strict corpus passed. This adds 0.10 weighted points. Unions and bitfields remain outside this mapping.

The latest reassessment adds 0.25 decompiler category points for positional scanf destinations. Reordered arguments, suppressed conversions and invalid numbering are covered by unit tests. Compiled SysV and Win64 O0/O2 fixtures and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.25 decompiler category points for wide-character printf conversions and positional formats. SysV and Win64 O0/O2 executable fixtures, Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 decompiler category points for recovering adjacent incoming stack arguments copied through 128-bit registers. Win64 O0/O2 printf and scanf fixtures verify the previously lost pointer and mixed floating arguments. SysV fixtures, Rust tests and the strict corpus passed. This adds 0.10 weighted points.

The preceding reassessment adds 0.25 decompiler category points for positional printf arguments, repeated positions, positional width and precision, and %n destinations. Conflicting types, gaps and mixed numbering are rejected. Compiled O0/O2 behavior and strict corpus tests passed. This adds 0.05 weighted points.

The preceding reassessment adds 0.50 decompiler category points for literal scanf-family calls, including typed destinations, suppression and scansets. Compiled x86-64 O0/O2 tests verify behavior and named pointer casts. Glibc scanf redirects resolve to their public prototypes. The strict corpus passed. This adds 0.10 weighted points.

The preceding reassessment adds 0.75 decompiler category points for literal printf-family variadic calls. The format supplies promoted argument types and ABI locations, including mixed floating and stack arguments and tail calls. Compiled x86-64 O0/O2 behavior and strict corpus tests passed. Positional formats, long double and unknown formats remain unsupported. Win64 handling was verified in the subsequent stack-copy reassessment. This adds 0.15 weighted points.

The preceding reassessment adds 0.50 decompiler category points for floating union members recovered from explicit bit reinterpretations and typed pointer loads. Compiled arm64 and x86-64 O0/O2 tests verify behavior and named output. The strict corpus passed. This adds 0.10 weighted points.

The preceding reassessment adds 0.25 decompiler category points for signed union members selected by an explicit matching-width cast. Compiled arm64 and x86-64 O0/O2 tests verify behavior and named output. The strict corpus passed. This adds 0.05 weighted points.

The preceding reassessment adds 0.25 decompiler category points for uniquely sized union pointer members on known target ABIs. Compiled arm64 and x86-64 fixtures verify chained member access and behavior. All Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The preceding reassessment adds 0.50 decompiler category points for unique unsigned union members selected by exact load width, including nested unions. Ambiguous same-width members and nonzero offsets remain unsupported. Compiled arm64 and x86-64 O0/O2 tests assert named recovery and recompiled behavior. The strict corpus passed. This adds 0.10 weighted points.

The signed-bitfield matcher also recognizes a left shift followed by a signed right shift, with unit coverage for the exact layout. The strict corpus and compiled behavior tests passed. No additional score is assigned because optimized compiler output has not yet demonstrated a new named-field recovery.

The latest reassessment adds 0.25 decompiler category points for wide-character printf conversions and positional formats. SysV and Win64 O0/O2 executable fixtures, Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 decompiler category points for SysV register-passed nested records and fixed arrays with floating fields. Compiled O0/O2 argument and return fixtures, Rust tests and the strict corpus passed. This adds 0.10 weighted points. Unions and bitfields remain outside this mapping.

The latest reassessment adds 0.25 decompiler category points for positional scanf destinations. Reordered arguments, suppressed conversions and invalid numbering are covered by unit tests. Compiled SysV and Win64 O0/O2 fixtures and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.25 decompiler category points for wide-character printf conversions and positional formats. SysV and Win64 O0/O2 executable fixtures, Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The latest reassessment adds 0.50 decompiler category points for recovering adjacent incoming stack arguments copied through 128-bit registers. Win64 O0/O2 printf and scanf fixtures verify the previously lost pointer and mixed floating arguments. SysV fixtures, Rust tests and the strict corpus passed. This adds 0.10 weighted points.

The preceding reassessment adds 0.25 decompiler category points for indexed record bitfields. Address-width multiplication and repeated-index LEA expressions can recover named unsigned fields. An optimized x86-64 fixture asserts the named member, and compiled behavior tests and the strict corpus passed. Optimized signed extraction remains incomplete. This adds 0.05 weighted points.

The preceding reassessment adds 0.25 decompiler category points for bitfields accessed through constant byte-adjusted pointers. Compiled arm64 and x86-64 O0/O2 tests cover indexed signed reads and updates. All Rust tests and the strict corpus passed. This adds 0.05 weighted points.

The preceding reassessment adds 0.25 decompiler category points for nested bitfield paths, including fixed-size arrays. Unit tests cover indexed paths and signed extraction. Compiled arm64 and x86-64 O0/O2 behavior tests and the strict corpus passed. This adds 0.05 weighted points.

The preceding SysV reassessment adds 0.50 decompiler category points for SysV unaligned record arguments, including stack reconstruction and preservation of subsequent register arguments. O0/O2 caller and entry fixtures, Rust tests and the strict corpus passed. This adds 0.10 weighted points.

The preceding reassessment adds 0.75 decompiler category points for SysV
memory-class return buffers at entry and at proven call destinations.
Compiled O0/O2 fixtures cover unaligned returns, shifted stack arguments,
vector copies and pushed call arguments. Other destinations remain unverified.
This adds 0.15 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.25 decompiler category points for Win64
register records with unaligned fields and typed small-record call results.
O0/O2 fixtures cover packed integer and floating fields.
This adds 0.05 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.25 decompiler category points for Win64
packed record size classification and split frame-store reconstruction.
Compiled O0/O2 fixtures cover three-, five- and seven-byte records.
This adds 0.05 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.5 decompiler category points for Win64
return-buffer calls to proven local and forwarded destinations. O0/O2
fixtures cover integer and mixed records, with stack-pointer aliases
tracked through register copies. Other destinations remain unverified.
This adds 0.10 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.5 decompiler category points for Win64
hidden return buffers and shifted incoming arguments. O0/O2 executable
fixtures cover conditional, mixed and copied results. Variadic signatures
and hidden-buffer call-site reconstruction remain unsupported.
This adds 0.10 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.5 decompiler category points for Win64
indirect record arguments. Entry and call fixtures cover register and
stack pointers, local mutation and reconstruction from proven stores.
Unproven copies and hidden return pointers remain unsupported.
This adds 0.10 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.25 decompiler category points for Win64
small-record call reconstruction, including packed stack arguments.
O0/O2 cross-compiled caller fixtures execute the recovered C. Large
indirect records and hidden return pointers remain unsupported here.
This adds 0.05 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.5 decompiler category points for Win64
small-record argument and return recovery, including mixed scalar fields
and packed stack arguments. Cross-compiled O0/O2 fixtures execute the
recovered C. Indirect large records and Win64 aggregate call sites remain
unverified. This adds 0.10 weighted points as a subjective coverage judgment.

The preceding reassessment adds 0.25 decompiler category points for
packed float-pair entry and call recovery, lane shuffles and scalar
temporary typing. O0/O2 compiled fixtures and the strict corpus passed.
This contributes 0.05 weighted points, a subjective coverage adjustment.

The preceding reassessment adds 0.25 decompiler category points for
mixed integer/float eightbyte classification and bit-preserving
entry, return and call recovery. Compiled O0/O2 fixtures cover both
field orders. This contributes 0.05 weighted points, a subjective
coverage adjustment.

The preceding reassessment adds 0.25 decompiler category points for
stack-passed SysV call arguments and proven 128-bit stack copies.
Compiled O0/O2 callers cover large records and register exhaustion.
This contributes 0.05 weighted points. The adjustment is a subjective
coverage judgment. Unknown stack stores remain outside recovery.

The preceding reassessment adds 0.5 decompiler category points for the
combined SysV by-value aggregate return, entry and register-call recovery,
stack fields and fixed arrays, and the verified SSE2 unsigned conversion
idiom. Compiled O0/O2 aggregate fixtures and conversion boundary tests
passed. This contributes 0.10 weighted points. Stack-passed call arguments,
several SIMD classifications and direct IDA comparisons remain unverified.
The change is a reviewer judgment of expanded coverage.

The preceding reassessment adds 0.5 decompiler category points for the combined
verified improvements to callee and local record layouts, pointer
provenance across calls, signed narrow loads, wide unsigned products and
shrink-wrapped nested-loop reconstruction. This contributes 0.10 weighted
points. Reliability gains 0.5 category points for reproducible stripped
synthetic scale measurements with Lens-only peak memory, contributing 0.05
weighted points. The workloads are generated and leave real large programs
unverified. These are subjective adjustments and do not establish measured
equivalence to IDA Pro.

The earlier review adds 1.0 category points to decompilation for ARM64
acquire/release access, LSE operations, paired CAS and cross-block exclusive
retry recovery, plus x86 wide division. Executable fixtures cover sampled
values and ordering variants. Type/debug gains 0.5 category points for
nonzero Rust discriminator offsets and C11 atomic layouts. These are
conservative reviewer judgments of added capability, contributing 0.25
weighted points. They do not measure equivalence to Hex-Rays or concurrent
correctness. Other category ratings remain unchanged.

Format credit covers COFF bigobj, ELF metadata and analysis-only x86-64/AArch64 PIC GOT relocations. Static
analysis credit covers additional function-start evidence. Decompiler credit
covers ABI aggregate and callback recovery, cross-block provenance and
expression simplification, x86 XADD/CMPXCHG lifting and width-truncated comparison recovery. Debug type credit covers compressed sections,
debug links, universal dSYM selection, flexible arrays, nullptr types and optimized variable locations and constants. Workflow credit covers automatic
window launch, interactive MCP controls, live workspace search, menus and the docked assistant.
Reliability receives limited credit for expanded executable regressions and the current strict corpus run. Large-program scale remains unverified.
No increase was assigned to debugging and tracing without new evidence.

The current strict source-known suite passed all 126 checks, including ARM64 and x86-64 fixtures. The report is in `benchmarks/decomp/baselines/current-strict-macos.json`. Selected loader, debug-information and MCP smoke tests also passed. Both architectures passed
44/44 structural checks and 46/46 source type checks. Qualified exact
signatures were 21/22 on both architectures at O0 and O2. These tests
do not establish real-world IDA equivalence. The revision from 57.37% assigns 0.10 points to formats, 0.20 to decompilation, 0.10 to debug types and 0.05 to reliability. These are conservative reviewer judgments for the newly verified capabilities, not measured gains against IDA. Earlier per-change notes retain the estimate at the time. The category adjustments are
subjective, and the historical uncertainty of roughly four points remains
a useful caution. The 65% target is unverified.

## Previous audit

The last published source estimate in the roadmap was 55.36% for Lens 1.1.0. It used the following weights. This estimate has not been validated against IDA Pro runtime results.

| Capability | Weight | Published estimate |
| --- | ---: | ---: |
| Formats and processors | 20% | 35.4% |
| Static analysis and navigation | 20% | 67.5% |
| Decompiler and type recovery | 20% | 67.8% |
| Types and debug information | 10% | 54.5% |
| Debugging and tracing | 10% | 57.7% |
| Workflow and interchange | 10% | 63.0% |
| Reliability and scale | 10% | 37.0% |

## Evidence and gaps

Windows COFF object files now map code and data sections at synthetic
addresses and recover local symbols. Supported local absolute, relative,
ARM64 branch and ARM64 page relocations are applied to the analysis image.
The COFF smoke test checks calls, data references and pointer relocations
for x86, x86-64 and ARM64 at O0 and O2. Direct external branches and
`__imp_` references use named analysis-only import slots on all three.
ARM64 import calls use a bounded ADRP/LDR/BLR sequence recognizer to
recover references and names in pseudocode. More complex sequences remain
unresolved.
Their runtime values and provider libraries remain unknown. Other unresolved
externals and unsupported relocations are counted in the loader notes.
COFF uses the Windows calling convention and C data model.
Relocated x86-64 and ARM64 `.pdata` entries also seed function discovery.
The smoke test hides function symbol classes while retaining relocation
indices and checks recovery of a previously named function.
COFF bigobj headers and 32-bit section numbers use the same mapping and
relocation path. The smoke test converts each small compiler fixture to
bigobj and compares symbols and call references. It does not exercise a
compiler-generated large object. A synthetic fixture separately checks
symbol recovery from section 65,537.

GNU ELF imports now use the dynamic symbol version tables to identify the
recorded dependency and version. Unversioned imports with multiple dependencies
remain unattributed. The two-library fixture verifies both records with
`python3 scripts/elf-version-smoke.py --lens target/debug/lens`.
Versioned exports expose their version and default status in the desktop,
JSON and MCP listings. The fixture checks both default and non-default
versions of the same symbol.
The loader also reads GNU version tables through dynamic program metadata
when section headers are absent. The fixture removes section headers from
both the executable and shared library and checks the same records.
For ELF function discovery, Lens also reads the `PT_GNU_EH_FRAME` search
table and validates FDE/CIE references. The sectionless fixture checks that
an uncalled function still appears in the recovered entry hints.

DWARF type recovery supports ELF `SHF_COMPRESSED` zlib and zstd sections
and GNU `.zdebug_*` zlib sections. The reader limits declared debug section
size and bounds zstd output. Run
`python3 scripts/dwarf-compression-smoke.py --lens target/debug/lens`
to check recovered types against compressed ELF fixtures.

[Hex-Rays describes](https://hex-rays.com/ida-pro) more than 70 processor families and more than 15 decompilers, along with remote debugging, scripting, a headless library, and agent integration. Lens supports a smaller set of processor families with uneven lifting depth. The installed IDA Free application cannot establish parity with the full Pro offering.

The source-known decompilation corpus in `benchmarks/decomp` measures simple structural and type checks for optimized and unoptimized programs. Its output includes pseudocode for review. Separate harnesses sample behavior after recompilation. The corpus is too small to establish general accuracy or assign a parity score.

The smoke corpus exercises loading and analysis on available host binaries. The golden corpus checks selected deterministic instruction and pseudocode results across architectures. These checks cover specific cases and do not establish broad correctness.

The live MCP launch smoke also verifies workspace search, guarded result selection,
and automatic window launch. All 295 Rust tests passed on the current worktree.

The MCP window bridge supports opening local binaries, navigating the active view, inspecting its state, opening panels, and editing annotations. A live session can verify the window connection and navigation. The embedded assistant uses its existing window.

The server can start without a binary. A live macOS session opened a binary through `lens_open_binary`, navigated to pseudocode and opened the Types panel. The headless smoke script also checks recovery from a failed open.

Automatic MCP launch now waits for the window's bridge handshake before
returning success. The live launch smoke test opens a window from an idle
server and navigates it. Startup errors are reported when the process exits
or the desktop reports a loading failure. Startup allows up to 120 seconds
without progress and 15 minutes overall.

```sh
python3 scripts/mcp-launch-smoke.py --lens target/debug/lens
```

## Local corpus results

The current source was checked on Apple Silicon using Apple clang and Mach-O files compiled at `-O0` and `-O2` without debug information.

| Architecture | Structural checks | Source type checks |
| --- | ---: | ---: |
| AArch64 | 44 of 44 | 44 of 46 |
| x86-64 | 44 of 44 | 44 of 46 |

These are pattern checks over ten small functions at two optimization levels. They can accept incorrect pseudocode and miss valid alternative representations. Source type checks include return types and selected parameter types. Direct accesses and indexing with a matching stride can suggest scalar pointees, including through unique entry-block spills. Register widths and memory accesses do not establish original signedness or record layouts. The callback signatures use ABI word types when the original types are unknown.

The five scalar functions also passed recompilation and sampled behavioral comparisons at both optimization levels for both architectures. This covers 20 generated function bodies. It does not establish equivalence for arbitrary inputs or other functions.

Straight-line functions can now show a const-qualified scalar pointer when
the recovered input is only read. Stores and pointer escapes prevent this
inference. The qualifier describes observed use and does not establish the
original source declaration. `benchmarks/decomp/readonly.py` checks reads,
writes and escaping pointers at O0 and O2.

Width-matched signed and unsigned casts can inform scalar pointer types.
The analysis follows identical loads through control-flow joins and drops
conflicting evidence. The `signedness.py` fixture checks comparisons and
division on ARM64 and x86-64 at O0 and O2.

Stripped functions can now display candidate record layouts for distinct,
aligned fixed-offset accesses. Overlapping accesses and variable indexing
prevent inference. Contiguous homogeneous accesses remain possible arrays.
Generated fields describe observed storage widths and offsets, with padding
shown explicitly. Their names and signedness are provisional.
Width-matched signed casts can now identify signed fields. Conflicting
signed and unsigned casts retain the unsigned storage type.
`signed_records.py` checks arithmetic and field types on both architectures.
The `records.py` fixture recompiles recovered reads and writes and compares
sampled behavior on both architectures.
The MCP function-signature response also exposes these candidates in
`record_layouts`, with parameter indices, field offsets, widths and alignment.
An agent can save a reviewed candidate under a new type name with
`lens_save_record_layout`. The tool checks the target ABI layout and rejects
existing names. The record fixture verifies persistence across MCP sessions.
The `lens_apply_parameter_type` tool applies a saved struct pointer to an
inferred function parameter. The fixture checks the resulting signature and
field rendering after reopening the session. Declared prototypes remain
authoritative and must be edited separately.
The `lens_set_address_name` tool can also name mapped data and code labels.
An empty name restores the automatic name. The MCP smoke test verifies
renaming, persistence and clearing in pseudocode.
The type parser accounts for four-byte alignment of 64-bit scalar fields on
i386 SysV and Darwin targets. `scripts/type-abi-smoke.py` compares nested
record sizes, alignments and offsets with Clang for i386 Linux, i686 Windows,
x86-64 Linux and ARM64 Linux.

The memory behavior harness passed all 20 bodies across both architectures using the fixture's SIMD helper definitions. It covers valid array lengths and indices in isolated workers. These helpers cover the operations in the fixture and do not establish general SIMD correctness.

The callback harness also passed both optimization levels on both
architectures using bounded inputs. Callback return widths can remain
ambiguous in stripped binaries.

An additional narrow-load corpus checks signed and unsigned byte and
halfword parameters at both optimization levels. The generated bodies
passed boundary samples on both architectures. Sign extension provides
evidence for signed pointees, and explicit 32-bit return-register writes
prevent narrow expressions from being emitted as narrow return types.

The discovery corpus recovered all 16 source-known function entries at
`-O0`, `-O1`, `-O2` and `-O3` on ARM64 and x86-64, with and without
fixture symbols. The macOS runs included dSYM files for the symbolized
builds. Stripped builds retained function-start and unwind metadata.
This measures entry recall for a small fixture and does not establish
precision or discovery in binaries without metadata.

DWARF recovery resolves section-relative references within and across compilation units, including Apple's dSYM reference forms. C++ callback and reference signatures passed the debug-type regression on both architectures. A synthetic multi-unit fixture checks cross-unit member layouts. Supplementary object references remain unsupported.

The bit-operation corpus recompiles rotations, extraction, and signed and
logical shifts at `-O0` and `-O2` for ARM64 and x86-64. Boundary and
random samples passed. Callback-width tests also passed for 32-bit and
64-bit arithmetic results. Forwarded callback return types remain ambiguous.

Run the commands below from the app directory after building Lens.

```sh
python3 benchmarks/decomp/measure.py --lens target/debug/lens --arch arm64
python3 benchmarks/decomp/measure.py --lens target/debug/lens --arch x86_64
```

## Work needed for the 65% target

Expand the corpus to cover multiple compilers, optimization levels, architectures, and stripped and debug builds. Compare recovered functions, control flow, types, and pseudocode against source ground truth. Record failures and measure behavior where recompilation is practical.

Expand instruction and ABI semantics for the most common unsupported cases, improve reconstruction across control flow merges, and measure debugger and database workflows on each supported platform. Review menu appearance and navigation on each supported desktop platform.

Reassess each weighted category against documented capabilities and measured results. Record the evidence and uncertainty for each score before claiming the 65% target.

The in-app context and tools menu components were rendered and reviewed in
light and dark themes on macOS. Generate the preview with
`lens --view menu-preview --screenshot /path/to/preview.png`, optionally
adding `--dark`. Native menu interaction and other desktop platforms still
require visual verification.

The workspace menu now moves categories into a More menu at narrow widths.
The compact toolbar shortens the file label and keeps format and architecture
in its tooltip. A 680-pixel-wide preview was rendered on macOS using
`LENS_W=680 LENS_H=700`. Interactive navigation and Windows/Linux appearance
still need verification.

The optional `compare_ida.py` runner compares function-entry recall on
the same fixture. The installed IDA Free executable returned a license
error during the attempted run. The report pipeline was checked with a
synthetic exporter, so actual IDA export remains unverified.

## Signature comparison

The optional [Hex-Rays type API](https://python.docs.hex-rays.com/ida_typeinf/index.html)
and [decompiler API](https://python.docs.hex-rays.com/classida__hexrays_1_1cfunc__t.html)
exporter reads inferred function types from decompiled functions. It requires
licensed IDA, IDAPython and the relevant Hex-Rays decompiler. Its execution
inside IDA remains unverified on this machine.

```sh
python3 benchmarks/decomp/compare_types_ida.py --lens target/debug/lens --ida /path/to/ida --arch arm64
python3 benchmarks/decomp/compare_types_ida.py --lens target/debug/lens --lens-only --arch arm64
```

The source-known fixture has 22 signatures and 57 return/parameter slots.
The current Lens-only results are below. They measure coarse type categories
including signedness and pointer width, and do not measure semantic accuracy.
Some signedness distinctions cannot be determined from the machine code.

| Architecture | Optimization | Correct slots | Exact signatures |
| --- | --- | ---: | ---: |
| ARM64 | O0 | 54/57 | 20/22 |
| ARM64 | O2 | 55/57 | 21/22 |
| x86-64 | O0 | 54/57 | 20/22 |
| x86-64 | O2 | 54/57 | 20/22 |

The expanded corpus includes scalar floating parameters, floating loads,
nested pointers and unsigned loads. ARM64 scalar floating inputs are inferred
from entry-block reads before writes. Register-bank ordering remains heuristic.
The unsigned-load mismatch is ambiguous without additional type evidence.

ARM64 argument hints also consider W-register writes at all known direct
call sites and external tail jumps. The write must be in the same recovered
basic block as the transfer. A mixed-width tail-call regression checks that
the wider argument remains wide. A 32-bit write zero-extends the register and can occur for a
wider source value. These hints remain heuristic. The signature corpus
classifies function pointers as callbacks and does not score their nested
parameter types. Generated callback declarations are refined after assignment
inference using consistent argument sources. The canary fixture checks
nested parameter types explicitly on both architectures.

These results include unsigned input hints from logical right shifts, with
conflicting arithmetic shifts excluded. Explicit source casts can produce
the same instructions, so these hints remain heuristic.

Bounded callee analysis also propagates return types and unsigned parameter
hints through direct calls in the desktop, command-line and agent interfaces.
Signed arithmetic hints can discount register zero-extension casts. These
inferences may differ from the original source types.

For guarded x86-64 table returns, small mixed-sign values in a read-only
table provide a signed return hint. The lookup regression recompiles signed
and wide unsigned examples and checks boundary inputs.

Directly forwarded callbacks can also use a 32-bit result consumed at every
known direct call site as a width hint. A caller may truncate a wider result.
The callback regression checks both 32-bit and 64-bit forwarding at O0 and O2.
On ARM64 and x86-64 the scan can follow up to 48 fall-through instructions
through stack-canary checks. The taken branch is not analyzed by this
heuristic. The callback canary regression checks both architectures.

The bounded control-flow merge pass also handles a conditional edge that
jumps directly to the merge. It rejects re-evaluation when an arm writes
the condition's inputs. A unit test covers both the recovered conditional
value and the clobbered-input rejection.

These are source-grounded Lens results. IDA comparison and the overall
65% target remain unverified.

ELF type recovery also supports compressed DWARF and separate GNU debug
files. The debug-link smoke test checks adjacent and `.debug` lookup and
rejects a mismatched CRC. Build-ID lookup is implemented but has not been
verified against a system debug-file installation.

DWARF recovery now follows abstract origins and declarations for complete
parameter lists, retaining concrete names when arity agrees. It also walks
all sibling parameters and array dimensions. The C++ declaration regression
checks variadic methods at O0 and O2. The debug-type corpus checks
multi-parameter callbacks and a multidimensional array on ARM64 and x86-64.
DWARF signatures are also stored by function address. This allows
decompilation of C++ methods whose demangled names differ from their DWARF
names. The declaration regression checks two overloads at O0 and O2.
Same-named static functions from different compilation units retain their
address-specific signatures. The `duplicate_names.py` regression checks two
such functions. Named user annotations take precedence.

Universal dSYM loading selects the target CPU from both fat32 and fat64
containers. The macOS `dsym-fat-smoke.py` fixture checks both slices using
different source signatures.

Subprogram discovery also accepts DWARF range lists without a low PC.
An explicit entry PC takes precedence. Without one, the lowest nonempty
range supplies a candidate entry. A synthetic DWARF 4 unit tests this
fallback, including out-of-order ranges.

Packed DWARF bitfields use the byte span containing each field. This
preserves layouts where the declared integer type is larger than the record.
The bitfield smoke test compiles little- and big-endian AArch64 ELF fixtures.
Fields spanning more than eight bytes remain unsupported.
The decompiler keeps raw bitfield storage loads scalar and casts pointer
values when rendering bitwise arithmetic. The bitfield behavior harness
recompiles raw, masked and signed loads for ARM64 and x86-64 at O0 and O2 and
checks all 256 byte values.
Exact masks of unsigned debug-described bitfields and matching signed
scalar sign extensions can be rendered as member accesses. The formatter
checks target byte order and bit position. Volatile pointers, ambiguous
matches and unsupported extraction patterns remain raw expressions.
Exact unsigned read-modify-write patterns can also render as field assignments
when the storage load, preserved mask and inserted bits match the layout.
More complex updates can remain explicit storage operations. The bitfield
behavior harness now checks writes across all byte values on both architectures
at O0 and O2. Known void prototypes suppress spurious register return values.
The C declaration parser now shares storage for corresponding signed and
unsigned standard integer bitfields. The layout unit test covers mixed
signedness and value extraction. This follows the common layouts checked
with Clang for Apple ARM64, Windows x64 and Linux x64. Other compiler ABI
bitfield rules still require explicit debug layouts.

The x64 rotate lifter now uses the memory operand size for memory
destinations. Previously it queried the register size even for memory
operands, producing an incorrect eight-bit rotate. The
`rotate_memory.py` regression assembles 8-, 16-, 32- and 64-bit cases,
recompiles the recovered C, and checks both the return value and memory
contents. Run it with `python3 benchmarks/decomp/rotate_memory.py --lens target/debug/lens`.

The x64 register forms of BT, BTS, BTR and BTC now recover the selected
bit as carry and preserve the prior zero flag. Modified values use
width-correct unsigned masks. The `bit_test.py` regression recompiles
recovered C for 32- and 64-bit operands and checks carry, modified values
and a preserved zero flag. Immediate-index memory forms also recover the selected bit and snapshot the
old value before writes. The regression checks memory updates and preserved
zero flags. Register-index memory forms now use signed word offsets and masked bit indices.
The regression also checks negative indices and updates across word boundaries
for 8-, 16-, 32- and 64-bit operands.

Scalar x64 SSE loads and stores now retain float or double pointee types.
The O0 and O2 COFF regression `float_pointees.py` recompiles recovered C and checks
arithmetic and writes. Floating-point inputs can also be recovered for void
functions. The return scan skips stack teardown and pointer evidence follows
unique entry spills. Scalar XMM return types now flow through branches and zero initialization.
The regression recompiles float and double accumulation loops at O0 and O2.
Scalar stack slots and temporaries retain their floating types. Packed SIMD
arithmetic remains incomplete.

Scalar x64 min/max now select the second operand for unordered or equal
inputs, including signed zeros. The `scalar_minmax.py` regression recompiles
legacy and VEX forms for both precisions and checks these cases. Floating-point
exceptions and upper SIMD lanes are outside this scalar check.

ARM integer division now preserves signed operands and handles zero divisors.
Signed minimum divided by minus one retains the architectural result.
`arm_division.py` checks 32- and 64-bit ARM64 cases against sampled boundaries.
ARM64 widening multiplication now extends each 32-bit operand before
multiplying. `arm_widening.py` checks signed and unsigned products,
accumulations and subtractions at boundary values.
High-half products on ARM64, RISC-V and PowerPC now show double-width
arithmetic. The corresponding regressions check signed, unsigned and
RISC-V mixed-signedness cases, including PowerPC word sign extension.
x64 multiply now respects operand widths and models carry and overflow
for implicit and explicit operand forms. The multiply regressions recompile
the recovered C and check boundary values.
BMI2 MULX now recovers the high and low destinations in their encoded order
and preserves the preceding flags. `x86_mulx.py` checks both operand widths.

Pointer-sized loads used as addresses can establish a second pointer level,
including indexed pointer arrays with matching strides. Narrow signed and
unsigned scalar casts can establish the nested pointee width and signedness. Scalar floating
loads retain their pointee type. ARM64 scalar floating returns are tracked
through control flow when the return register has consistent evidence.
The `indirect_pointees.py` regression recompiles stripped integer and
floating pointer-to-pointer fixtures on ARM64 and x64 at O0 and O2.

x64 scalar and packed SIMD arithmetic preserve integer condition flags.
Scalar SSE comparisons model unordered results using NaN checks. The
`simd_flags.py` regression recompiles recovered conditions for ordered,
unordered and self-comparison cases. Floating-point exception behavior is
outside the pseudocode model.

x64 ADD, ADC and SBB now recover carry, borrow and overflow expressions.
INC and DEC preserve the incoming carry flag. Logical operations and TEST
clear carry and overflow in the condition model. The `carry_chain.py`
regression recompiles 32- and 64-bit multiword operations and checks boundary
values, including intervening INC and DEC instructions.

Rotate-through-carry operations now recover values and carry across operand
widths. Overflow is modeled for immediate single-bit rotations. The
`rotate_carry.py` regression checks values and flags against sampled cases.
Signed conditions combine the preserved sign and zero flags with the new
overflow flag for single-bit rotations.
Partial register writes preserve untouched bits, including high-byte writes.
The `partial_registers.py` regression checks byte, word and dword writes.

Workspace menu headings now use measured text widths to determine when to
show More. The live MCP launch and navigation checks also cover reopening a
window after its bridge becomes stale. Compact menu layout was inspected at
640 pixels in dark mode.

Read-only pointer qualification now examines multiple blocks, including
conditional stores and pointer uses in register definitions. The
`readonly.py` regression covers loops and conditional writes at O0 and O2.
Optimized loops can remain unqualified when pointer use is ambiguous.

DWARF subroutine types now place named parameters inside function-pointer
and array declarators. The debug-type fixture checks a nested callback
signature on ARM64 and x64.

The live MCP bridge exposes `lens_get_debugger_state` for existing native
and LLDB sessions. It reports stopped registers and recent events without
starting or resuming a target. The window smoke checks the no-session response.
Live stopped-session snapshots still need an end-to-end debugger fixture.

A native stopped-child test now verifies snapshot state and reports missing
register access through the event history. On the local macOS host, obtaining
the Mach task port was denied. Terminating a paused traced child now delivers
SIGKILL through the tracer before waiting for cleanup. The test exercises an
owned test child, and full MCP transport with stopped registers remains unverified.

Workspace and listing context menus now scroll when their contents exceed
available viewport height. Focused entries scroll into view. Compact light
and dark menu previews were inspected at 640 × 560.

Read-only inference now rejects pointers passed to calls embedded in
straight-line register definitions. The regression covers this IR case and
adds compiled fixtures for writes and escapes through pointer aliases.

Unsigned comparisons against zero or one no longer imply unsigned source
pointers when equivalent to a zero test. The source-known corpus now recovers
21 of 22 exact signatures and 55 of 57 slots on both architectures at O0 and
O2. The remaining unsigned load is indistinguishable from a signed load in
these fixtures. These scores describe this corpus only.

Unused standalone calculations are now removed during decompiler cleanup.
Memory reads, calls, division, remainder and unknown expressions remain visible.
The cleanup has an IR regression and the full recompilation behavior suite passes.

Opening the prototypes panel again preserves the current draft. The live
bridge also protects existing dialogs from being replaced by a panel request
and reports each open panel once. The window smoke checks repeated opening.

Constant folding now applies fixed-width integer casts and preserves effectful
conditions even when both ternary branches match. Unsupported casts and
unsigned 64-bit values outside the signed expression range remain unfolded.
The Rust, golden and recompilation behavior suites pass.

Untyped self-comparisons and subtraction remain in pseudocode when floating
values could be involved. The `float_self.py` host fixture recompiles comparisons
and subtraction with NaNs, infinities and signed zeros. It runs with the pointer
and signedness regressions in the full behavior suite.

DWARF record declarations now place array and callback member names in their
C declarators and retain bitfield widths. The debug-type fixtures check the
structured layout on ARM64 and x64, with a separate declaration-format test.

Unsigned 64-bit enum values are retained in DWARF, BTF, and parsed C
records, including values above `i64::MAX`. Pseudocode uses the corresponding
64-bit bit pattern for lookup. Script values outside the scripting engine's
signed integer range are returned as decimal strings. The debug-type fixtures
and BTF unit test cover high-bit and maximum values.

Scalar parameter inference now uses consistent ordered comparisons, division,
remainder and shift evidence. Comparisons with constants stay conservative to
avoid treating loop bounds as unsigned source types. Integer literal operands
and conditional arms retain their usual arithmetic conversions, including
unsigned division returns on ARM64. The signedness fixtures cover both targets.

Directly forwarded callbacks without observed callers now use a conventional
32-bit int return fallback. This is a heuristic and can misidentify wide or
void callbacks. Consistent observed call-site widths take precedence. The
strict source-type corpus passes 46 of 46 checks per architecture, and separate
callback fixtures exercise observed 32- and 64-bit results.

Directly forwarded pointer arguments now inherit matching declared callee
parameter types when no stronger local type is available. Conflicting callee
types are discarded. ARM64 tail calls to declared functions recover their
ABI argument locations, and fortified libc copy and string routines have
built-in declarations. The forwarded-pointer fixture covers both architectures
at O0 and O2, including a checked copy entry point.
Forwarded `size_t`, `ssize_t`, `uintptr_t`, and `intptr_t` parameters now
use the target ABI's integer width and signedness when a declared callee
supplies consistent evidence. The copy fixtures check length and capacity
parameters on ARM64 and x86-64 at O0 and O2.
Conditional pointer merges now recognize common equivalent integer spellings
such as `int` and `int32_t`, retaining combined pointee qualifiers. Different
signedness, nested pointers and ambiguous 64-bit spellings remain distinct.

ARM64 32-bit bitfield insert masks now rotate at the instruction width,
preserving wrapped bits. Exact signed bitfield update patterns can render as
field assignments. The behavior fixture exercises signed and unsigned updates
with boundary values on ARM64 and x86-64 at O0 and O2.

Pointer subtraction now recognizes equivalent integer spellings and plain
integer typedefs when determining the result type. Distinct signedness and
incomplete targets remain unresolved. The expanded strict corpus also runs
integer arithmetic on both architectures and includes standalone floating,
bit-test, rotate-memory, declaration and argument-forwarding checks.

Multidimensional record members now render variable indices using the
individual dimension strides. Nested field loads preserve declared scalar and
pointer types when the access exactly matches the field extent. Unit tests
cover multiple indexed axes, constant offsets, and partial loads.

Declared member types now propagate through local and return-type inference,
including chained pointer loads. Matching pointer casts around member addresses
can be removed when the field type and load width agree. A compiled debug-info
fixture checks pointer and floating member rendering on ARM64 and x86-64.

The window bridge now exposes pause, resume and instruction-step controls for
existing local native or LLDB sessions. It checks the process ID and current
state, and reports available controls in the debugger snapshot. Native stepping
supports bounded batches of up to 1000 instructions. LLDB steps one instruction.
The agent cannot launch or attach a target through this control endpoint.
Native child tests cover process mismatch, state rejection, pause/resume and
single-step. The live MCP smoke test covers unavailable-session rejection.

DWARF frame-relative locals now retain canonical-frame offsets until the
target ABI is known. The x86-64 DWARF register mapping was corrected, and
ARM and RISC-V stack-relative locations can be matched against observed
stack-pointer offsets. Ambiguous slots remain unnamed. Compiled ARM64 and
x86-64 debug fixtures check local names, types and recompiled behavior.

Nested record accesses at offset zero now descend to the scalar member.
Constant member rendering checks the declared field width before replacing a
load. Regression tests cover nested fields, typedefs and direct accesses.

DWARF line programs now provide instruction address ranges with source paths,
line numbers and optional columns. The listing and pseudocode show available
locations on hover. The listing context menu can copy a location, and MCP
exposes `lens_get_source_location`. Paths are debug metadata and may not exist
on the local machine. The compiled debug-local fixture checks address ranges
and missing-location responses on ARM64 and x86-64.

ARM signed addition flags now account for overflow when recovering branches.
Representable immediate thresholds render as direct signed comparisons.
The structurer folds sole nested conditionals into else-if chains while
preserving their instruction addresses. A compiled ARM64 fixture checks signed
boundary values and recompiles the resulting pseudocode.

The listing context menu and MCP now share action definitions. The
`lens_listing_context` tool lists actions at a mapped address and activates
them in the connected window. Copy actions also return the copied text to the
agent. The launch smoke test exercises listing, activation, dialog cancellation
and copying in a live window.
Listing actions that cannot apply at the current address now display an
explanation in the context menu. The agent receives the same availability
information and rejects attempts to activate disabled actions.
Menu previews were checked in light and dark themes. Long workspace menus
expand beyond the initial popup height when space permits, exposing the final
actions. The context preview uses the current address and its availability.

ARM64 addition carry and overflow expressions use unsigned arithmetic.
Zero tests retain the original result expression to preserve loop recovery.
Full-width incoming integer registers used in addition flags retain their
width when the result is used only for a boolean comparison. A compiled
fixture checks twelve condition codes at 32 and 64 bits over boundary inputs.

Arithmetic and conditional type inference now accounts for the width and
signedness of emitted integer literals. ARM64 numeric immediates remain
numeric even when their value coincides with a named image address. PC-relative
address instructions retain symbol resolution. A compiled fixture checks
recompiled behavior for constants that coincide with the Mach-O image header.

Conditional callback types now retain a signature when plain typedefs or
equivalent integer spellings differ between branches. Pointee qualifiers,
signedness and variadic status must still agree. Unit tests cover both merge
directions and incompatible signatures.

Read-only pointer inference now follows proven address-register origins and
allows simple register copies and constant increments. The optimized scalar
loop fixture checks qualification on ARM64 and x86-64, alongside loops that
write through or pass the pointer to a call. Vectorized and unrolled loops
can still lose the qualifier.

Proven address-register origins also support variable offsets. The offset
expression is checked for pointer escape and calls. Tests cover indexed reads,
stores and calls in the offset.

Branch conditions now distinguish address comparisons from escapes.
Dereferences and calls within conditions are still inspected. Register reuse
can still obscure read-only qualification in vectorized reductions.

Workspace submenus now show the same availability reasons as the agent menu
listing. Their entries remain visible when no program is loaded so the reason
for an unavailable action can be inspected.

The live bridge can navigate from a C pseudocode row to its analyzed
instruction. It checks the function and row text before moving the window.
The window smoke test verifies the listing cursor and stale-row rejection.

Assignments that advance a recovered pointer by an integral number of
elements now render as pointer increments or compound assignments. Unaligned
offsets and unknown element sizes retain the original arithmetic. Unit tests
cover positive, negative and unaligned steps.

Direct nested loads can now recover a read-only second-level pointee.
Writes through the loaded pointer and calls that receive it veto the qualifier.
The read-only fixture checks these cases on ARM64 and x86-64 at O0 and O2.
The signature comparator also preserves intermediate pointer qualifiers and
variadic callback parameters.

ARM64 byte-offset jump tables can now recover the normalized selector when
the table base is a constant or address expression. The dense-switch fixture
recompiles the recovered dispatch and checks every case and nearby defaults
on ARM64 and x86-64.

ARM64 switch records now recover a nonzero case base when the indexed load
and unsigned range check use the same adjusted register. The decompiler
displays the corresponding case values. The dense fixture checks labels
20 through 35 and recompiles the dispatch. Unrecognized adjustments retain
normalized labels.

x86 switch case bases now require a matching index register, unsigned guard,
and selector adjustment. The analysis follows the dispatch register to its
indexed load and ignores unrelated arithmetic. Dense-switch tests check the
original labels and recompiled behavior on x86-64.

The x86 selector adjustment also accepts a register-relative LEA. ARM64
bare return paths can recover the incoming X0 value when another path
establishes a value return and every incoming path preserves X0. The dense
fixture exercises an unchanged selector on the default path. Unit tests
reject recovery across register writes and calls.

Functions with recovered switches can examine up to 32 functions in the
bounded callee-summary pass. This preserves return-width evidence across
dense dispatches with more than eight callees. Recursion depth and per-child
limits remain bounded. The dense fixture checks the recovered 32-bit result.

Signed 32-bit input types can now inform return inference for a shifted-copy
addition used to implement multiplication. The unsigned cast used to preserve
shifted machine bits alone does not determine the source result's signedness.
Unsigned inputs remain excluded from this heuristic. Signedness can still be
ambiguous when the instruction sequences are identical.

ELF RELA relative relocations are now applied to the analysis image at
link-time virtual addresses. This restores function-pointer tables and
initialization arrays whose file bytes contain zero placeholders. REL and
packed RELR pointers already contain the link-time value at zero load bias.
Symbolic and resolver relocations remain unresolved. The ELF relative smoke
test checks x86-64 and AArch64, both with and without section headers.

ELF initialization and cleanup arrays now supply function boundary hints
even when section headers are absent. Dynamic initialization and finalization
entry points are also considered. The relative relocation fixture checks
constructor and destructor discovery in sectionless images.

DWARF stack locations expressed with a base and one or more unsigned
constant additions now resolve to the resulting stack offset. Register
value expressions and unsupported operations remain unrecognized. The
live window smoke test also opens and checks all seven workspace menus.

Nested callback and array pointers retain their declarator structure in
DWARF signatures. Functions returning these pointers now render as valid C,
and the prototype editor's parser can round-trip those declarations.
The debug-type fixture compiles and executes a recovered callback return.

The MCP bridge now recognizes windows opened through relative paths or
symlinks, using the window's canonical file path. Annotation saves use the
canonical path as well, with a fallback for older records under the original
path. The discovery smoke test launches from a different working directory
and checks window reuse and the saved annotation path.

The agent can open individual workspace submenus and read their visible
state through `workspace.submenu`. The live launch smoke test checks all
six submenus at compact and standard window widths.

Generic ABI argument mapping now stops after an aggregate or wide value
whose register and stack allocation is unknown. This prevents subsequent
parameters from being assigned incorrect locations. Aggregate classification
and reconstruction remain incomplete.

For AAPCS64, known integer-only records up to 16 bytes now consume their
register slots. Full-width fields aligned to register boundaries can render
as named member accesses. Simple homogeneous aggregates of up to four
float or double fields now use the SIMD argument registers, including
register-bank exhaustion. The optimized debug fixture recompiles and runs
integer and floating record examples. Nested homogeneous records and fixed
multidimensional arrays of floating fields or records also retain their
member paths. Unions, padding and other ABI cases need further work.

Known AAPCS64 homogeneous floating-point return records can be reconstructed
from SIMD return registers using C compound literals. Optimized fixtures
recompile and execute both simple and nested record returns. This depends on
available type layout information and does not cover arbitrary aggregate returns.

Known AAPCS64 integer-only records up to 16 bytes can also be returned as
named compound literals. Field extraction accounts for byte order and
rejects overlapping fields, bitfields and fields crossing register boundaries.
The optimized debug fixture recompiles and executes two-word, mixed-width
and four-double returns. Nested integer records and fixed arrays are also
reconstructed when their scalar fields fit within individual result registers.
An optimized nested-array fixture exposed a narrow C shift operand in AArch64
lifting. The shift now uses the instruction's unsigned register width.

AAPCS64 integer arguments now use nested record and fixed-array layouts
to reconstruct register contents from named members. Packed register
expressions can be verbose. The optimized fixture recompiles and executes
a nested mixed-width argument example. Direct calls with known AAPCS64
record parameters now reconstruct register-passed compound literals.
Known integer and homogeneous floating-point record results retain their
types through subsequent instructions. The fixture recompiles and executes
forwarded arguments and modified results. Stack-passed integer records and
homogeneous floating records now use their declared field offsets on entry
and at direct call sites when the outgoing stores are known. Fixtures cover
both register-bank exhaustion paths and subsequent scalar arguments.
Scalar values in the preserved low lanes of V8–V15 survive calls. Variadic
aggregate calls and indirect aggregate signatures remain incomplete.

AArch64 indirect calls through declared function-pointer inputs now use the
callback prototype for integer and floating-point argument and return registers.
Recovery is limited to the entry block before the first call. The optimized
DWARF fixtures recompile and execute both mixed-argument integer and floating
return callbacks.

Declared AArch64 callbacks can also receive reconstructed homogeneous records
and return integer records. The prototype parser preserves unnamed tagged types
such as `struct LensFloatPair` in function-pointer signatures. Optimized
fixtures execute both callback cases after recompilation.

The macOS View and Navigate > Sidebar menus now show checkmarks for the
current selection. Selection and availability update with application state.
The native menu builds on macOS and the automatic window-launch and navigation
smoke test passes. Visual inspection of native menu rendering remains useful.

Prototype parsing preserves unnamed qualified typedefs and `long double`.
Normalized function-pointer types retain pointer return types and reject
multiple levels of function-pointer indirection until dereferenced.

On x86-64, declared callback inputs now supply argument and return types for
indirect calls in the entry block. Local pointer-sized spills retain the
signature until overwritten. Overlapping stores invalidate it. The System V
fixture recompiles and executes mixed integer and floating callbacks at O0
and O2. Callback provenance across blocks remains limited.

Typed callback tail jumps now recover mixed scalar arguments on x86-64
and AArch64. AArch64 also reconstructs supported register-passed records.
Executable fixtures cover integer and floating returns at O0/O2 on System V
and optimized AArch64 callbacks. Unknown or variadic layouts remain limited.

AArch64 typed tail calls now recover scalar stack arguments from matching
incoming slots or known outgoing stores. Unchanged stack-passed records can
also be forwarded. Redundant copies to the same incoming record area are
omitted from pseudocode when their values match the tracked fields. Weighted
callback fixtures verify argument order after recompilation.

AArch64 direct tail calls now use declared callee signatures and the same
stack and record reconstruction as typed callback tails. Incoming record-area
stores are tracked without emitting invalid whole-record scalar assignments.
Weighted direct-call fixtures recompile and execute integer and floating cases.

Visual review at 760 × 620 and 1440 × 900 exposed oversized startup release
notes. Dialog widths now fit the viewport and release text wraps. Agent-owned
windows suppress the automatic release dialog while leaving it unseen for
human launches. The bridge rejects menu opening while a dialog is active.
The launch smoke test checks the initial dialog state.

Automatic checks that find the current version no longer show an update
notification. Agent-owned windows also start with available-update cards
hidden. Manual checks still display their result and available updates.
A compact live screenshot confirmed the menu remains unobscured.

The signature comparison now reports paired exact-signature outcomes and
correct slot totals on the same fixtures, including a separate qualified-type
comparison. Paired results are null in Lens-only mode. These counts do not
measure overall IDA Pro parity.

Read-only pointee inference now resolves register origins per basic block,
so a register reused for a scalar later in a loop does not automatically
veto a previously observed read-only pointer. On the local AArch64 O2
signature fixture, exact qualified signatures improved from 19/22 to 21/22.
The remaining unsigned-load signature is ambiguous without source types.
The per-block pass is limited to 128 blocks and falls back to the existing
analysis for larger functions.

x86-64 callback types propagate across basic blocks through full width
register copies and immutable entry spills. Register provenance follows
the target ABI across calls and is discarded at conflicting merges or
unrecognized writes. Spill recovery excludes overlapping writes, explicit
address escapes and calls with unknown or overlapping outgoing argument space.
An immutable spill can survive a call when it lies inside the allocated frame
and outside the callee's argument and home space. Functions above 128 blocks
retain entry block behavior. The System V fixture covers conditional
callbacks with mixed integer and floating point arguments at O0 and O2.
Additional fixtures recompile and execute callbacks after a separate call,
within one block and across a branch.
Declared output parameters can also establish the type of a local callback
slot. Its value may change through the call. Fixtures exercise replacement
of a callback at O0 and O2, including a tail jump.

Separate assignments and return paths now preserve equivalent narrow scalar
types. Conditional expressions still apply C integer promotions. A unit
test covers both cases with equivalent 16 bit type spellings.

The type parser preserves whitespace and line boundaries when removing C
block comments and rejects unterminated comments. Packing stack regression
tests cover named restoration and numeric overrides. The record ABI smoke
test compares packed sizes, alignments and field offsets with Clang across
five target triples. The weighted estimate remains unchanged pending a
broader audit.

Zero-width bitfield separators now follow distinct System V, ARM ELF and
Microsoft alignment rules. Union bitfields contribute their storage size
and apply target-specific alignment. Clang ABI comparisons cover these
cases, including packed records, across eight target triples.

Nonzero structure bitfields now share available bits across declared
integer types on non-Microsoft targets and leave trailing bytes available
to ordinary members. Packed wide values are read using up to 128 bits of
temporary storage. The ABI smoke test compares individual field positions,
sizes and alignments against Clang on eight target triples, including
big-endian ARM. The weighted score remains unchanged pending a broader audit.

The C record parser also expands comma-separated field declarations,
including pointer, array, bitfield and callback declarators. Clang layout
comparisons cover shared declarations across the same eight targets.

The x86 decompiler now lifts CBW and CWDE sign extensions. An executable
cross-byte bitfield fixture exposed the missing CWDE handling and checks
signed extraction and updates at O0 and O2 on x86-64 and ARM64.

The x86 bit-count lifter now models operand width and the defined flags
for POPCNT, TZCNT, LZCNT, BSF and BSR. An executable fixture checks counts
and flag consumers at O0 and O2. Undefined scan results are represented
as zero, and undefined flags remain explicit in pseudocode.

MOVBE loads and stores and BSWAP now produce width-specific byte-swap
expressions. Recompiled x86-64 pseudocode is checked against source values
for 16-, 32- and 64-bit MOVBE and 32- and 64-bit BSWAP at O0 and O2.

The discovery comparison now strips fixture symbols and retains the original
address map for scoring. Lens recovered 22/22 entries on ARM64 and x86-64 at
O0/O2. The stripped signature baseline recovered 21/22 exact qualified
signatures on ARM64 at both levels and 20/22 and 21/22 on x86-64.
The installed IDA Free executable refused batch analysis because it lacked
a valid license. No paired IDA result was obtained, and the weighted score
remains unverified.

Memory-backed x86 SETcc conditions are captured before partial-register
writes. This improved the stripped x86-64 O0 qualified signature baseline
from 20/22 to 21/22 by preserving read-only pointer evidence in a counting
loop. The unsigned-load signedness remains ambiguous from machine code.

The local window bridge now accepts commands up to 8 MiB and advances past
oversized malformed lines. Regression tests cover partial and large commands,
and live smoke tests cover automatic launch and reuse of an existing window.

The x86 lifter models string moves and stores with direction and register
updates. Recompiled pseudocode passes copy, fill and backward-copy fixtures
at O0 and O2. Repeated operations use explicit helper calls. This evidence
does not change the weighted parity estimate.

Single and repeated x86 string loads now preserve accumulator width and
zero-count behavior. Direction-flag facts propagate across control-flow
merges, with unknown values retained after conflicting paths or calls.
Executable fixtures check branched backward copies and 32-bit loads with
nonzero upper register bits at O0 and O2.

PE forwarded exports retain their named or ordinal targets and are excluded
from local function discovery. The generated DLL smoke test covers x86-64
and ARM64. Forwarder targets are exposed in JSON, MCP and the exports view.
DWARF instance layouts also ignore external static member declarations
without storage locations, with a synthetic producer-format regression.

PE export recovery also includes ordinal-only entries and skips empty address
table slots. The DLL fixture checks sparse ordinals and ordinal-only forwarders
on x86-64 and ARM64. Export ordinals are visible in the UI and API.

DWARF declarations preserve C++ lvalue and rvalue reference spelling,
including references to arrays and functions. C pseudocode uses the ABI
pointer representation. Recompiled fixtures check reference access, array
indexing, callbacks and returned references on ARM64 and x86-64.

x86 string comparisons and scans now preserve their width, direction,
remaining count and arithmetic flags. Repeated forms use explicit helpers
returning the last compared operands and remaining count. A zero count
preserves the prior flags. The executable fixture covers forward and backward
comparisons, scans, and zero counts at O0 and O2.

Comparisons and tests now supply flags across x86 control-flow merges when
all paths preserve the same comparison. The lifter snapshots operands at
the comparison, including memory operands, before later writes can change
them. Executable fixtures check signed branches, merged paths, overwritten
operands and memory, and invalidation after flag writes at O0 and O2.
Conflicting incoming comparisons remain unresolved by this pass.

ARM64 rotate lifting now reads register counts and masks them to the
operand width. The source-known fixture recompiles immediate and register
rotations at 32 and 64 bits and checks boundary values and counts. This
targeted correction does not change the weighted parity estimate.

ARM64 scalar fused multiply-accumulate and subtract now retain the correct
operand order and fused rounding. Return and input inference recognize these
operations, including indexed scalar lane zero. A recompiled executable
fixture compares all six forms against native execution. This targeted
correction leaves the weighted estimate unchanged.

DWARF array extents now use the compilation unit's language default when
the lower bound is omitted. Synthetic DWARF tests cover C and Fortran
defaults, explicit negative bounds and direct counts. Shared menu entries
and submenus also show a visible keyboard focus outline.

DWARF C++ data-member and method pointers now retain their source spelling
and Itanium ABI storage sizes in recovered record layouts. A native Clang
fixture verifies typedefs, direct fields, offsets and const method qualifiers.
Microsoft member-pointer layouts without explicit DWARF sizes remain unsupported.

Mach-O chained fixups now decode supported 64-bit rebase pointers into
link-time addresses in the analysis image. The loader retains import slots
and strips authentication metadata from recovered arm64e addresses.
Native-linked ARM64 and x86-64 fixtures verify mapped bytes, pointer tables
and imports. Synthetic tests cover supported pointer formats and bind
rejection. 32-bit chained rebases remain unsupported. The weighted estimate
is unchanged pending a broader reassessment.

ELF shared objects now resolve defined ordinary dynamic-symbol pointer
relocations at link-time addresses. The loader reports potentially
interposed references. Undefined symbols, TLS and IFUNC resolvers remain
unresolved. Cross-linked ARM64 and x86-64 fixtures check pointer values,
nonzero addends and unresolved imports.

Open workspace menu tabs now show an accent underline, including the
overflow menu. Light and dark macOS previews were rendered and reviewed.
The automatic window launch and navigation smoke test passed again.
Native menu appearance remains controlled by the operating system.

ARM64 scalar floating argument inference now follows reachable control-flow
edges and intersects definite writes at joins. Scalar conditional selection
also contributes return and argument type evidence. Native recompilation
checks float and double branch/select fixtures. Calls and conflicting scalar
types remain conservative.

ARM64 switch recovery now distinguishes inclusive unsigned guards from
exclusive guards when bounding the jump table. An assembled fixture puts a
valid-looking extra target immediately after each table and verifies that
both guard forms recover only the three reachable entries.

ARM64 add-with-carry and subtract-with-borrow instructions now preserve
width, carry input, and NZCV flags for the flag-setting forms. A native
recompilation fixture checks 32-bit and 64-bit results and twelve condition
codes against boundary inputs. This targeted improvement leaves the
weighted estimate at 57.37% pending broader comparative evidence.

ARM64 vector memory accesses no longer acquire scalar float or double
pointee types when the register is used as a vector. Vector helper result
inference now distinguishes 64-bit and 128-bit storage and scalar reduction
widths. Compiled ARM64 examples and the floating-argument fixture pass.
The weighted estimate remains unchanged pending wider validation.

Mach-O 32-bit chained pointer entries now restore both link-time pointers
and embedded non-pointer values using the segment's maximum valid pointer.
The smoke test checks synthetic legacy chains in linked ARM64 and x86-64
dylibs. These are encoded test fixtures, not native 32-bit linker output.
All 297 Rust tests passed. The weighted estimate remains 57.37%.

CodeView import now preserves C++ data-member and method pointers,
object const qualifiers, references and recorded pointer storage sizes.
A linked PDB fixture checks globals and record fields on x86 and x86-64.
The fixture uses Clang and the Rust LLVM linker. All 297 Rust tests passed.
The weighted estimate remains 57.37%.

DWARF array import now respects explicit row and column ordering and
Fortran's default column-major layout when constructing C-style dimensions.
Synthetic DWARF tests cover explicit ordering and language defaults. The
existing compressed DWARF and bitfield smoke tests passed. Native Fortran
compiler output has not been tested on this host. The score remains 57.37%.

x86 ADCX and ADOX now recover independent carry and overflow chains
while preserving the remaining arithmetic flags. Recompiled interleaved
fixtures passed for 32-bit and 64-bit operands and selected flag conditions.
All 297 Rust tests passed. The weighted estimate remains 57.37%.

Workspace menus now group related commands under visible section headings.
Popup sizing accounts for these headings, and workspace pane toggles use
stable labels with checkmarks. Dark previews of all seven in-app menus and
a light File preview were reviewed. Native macOS menu styling remains
controlled by the operating system. The live MCP launch smoke and all
297 Rust tests passed. The weighted estimate remains 57.37%.

The window bridge now remains attached while the desktop loads the same file.
Startup follows reported analysis progress, reports desktop load errors and
enforces idle and total time limits. The live launch and reconnect smoke
passed, along with 298 Rust tests. A long-running startup was not exercised
end to end on this host. The weighted estimate remains 57.37%.

x86 SHL, SHR and SAR now recover defined carry, overflow, sign, zero and
parity flags for 32-bit and 64-bit operands. Masked zero counts preserve
previous flags. Recompiled boundary fixtures passed. Overflow for multi-bit
shifts remains architecturally undefined. The weighted estimate remains
57.37% pending broader comparative evidence.

SHLD and SHRD now recover carry, overflow, sign, zero and parity flags,
including preservation for zero counts. Recompiled 32-bit and 64-bit
boundary fixtures passed. Counts exceeding the operand width for 16-bit
forms and overflow for multi-bit shifts have undefined architectural results.
The weighted estimate remains 57.37%.

CodeView enums now retain their recorded storage width and enumerators in
structured type records. Signed values are normalized using the underlying
type. Linked x86 and x64 PDB fixtures cover 16-bit, signed 32-bit and unsigned
64-bit enums. The weighted estimate remains 57.37%.

Enum formatting now avoids assigning enum names to arithmetic operands and
shift counts. Returned comparisons also receive symbolic enum members.
Linked PDB fixtures verify both cases on x86 and x64. The weighted estimate
remains 57.37%.

DWARF type imports now retain explicit alignment, including over-aligned
records. Nested type layout honors the recorded alignment above eight bytes.
A compiler-generated 32-byte-aligned record fixture passed on macOS.
The weighted estimate remains 57.37%.

DWARF arrays with an explicit noncontiguous element stride now retain their
known storage extent as bytes instead of being rendered as contiguous arrays.
Synthetic DWARF tests cover contiguous and padded cases. Element typing for
padded arrays and per-dimension strides remain unsupported. The weighted
estimate remains 57.37%.

DWARF array layout validation now checks per-dimension strides in row-major
and column-major order. Contiguous arrays retain element types. Padded
layouts use a byte extent when available. Synthetic multidimensional fixtures
cover both orders and mismatched strides. The estimate remains 57.37%.

MCP agents can now seed a missed function in executable memory with
`lens_define_function`. The start is saved locally and analysis is refreshed.
Connected windows reload the analysis settings and schedule reanalysis.
Headless and live-window smoke tests verified persistence and navigation.
The estimate remains 57.37%.

Mixed ARM/Thumb ELF sections now select instruction decoding from mapping
symbols and exclude marked literal data. A compiled fixture checks both modes
and the data boundary. Images without mapping symbols and interworking
relocations still have limitations. The estimate remains 57.37%.

ARM and Thumb literal loads now resolve their respective PC offsets and
Thumb alignment during lifting. The mixed-mode fixture checks named literal
references in pseudocode. Narrow load widths also distinguish opcode suffixes
from condition codes. All 305 Rust tests passed. The estimate remains 57.37%.

MCP agents can define byte, word, dword, qword, pointer and string data
or undefine an item with `lens_define_data`. The operation rejects overlap
with analyzed instructions and saves local annotations. Headless and live
window smoke tests passed. The estimate remains 57.37%.

Listing construction now checks cancellation while building rows and scanning
backed bytes. Large virtual zero-fill regions remain compact and preserve
extents beyond the 32-bit row length limit. A synthetic multi-gigabyte
virtual segment test passed without materializing the segment. The estimate
remains 57.37%.

The full source-known corpus was rerun on Apple Silicon after fixing an
unused vector declaration left in folded ARM64 pseudocode. Both ARM64 and
x86-64 passed 44/44 structural checks and 46/46 source-type checks, along
with the sampled behavior and regression fixtures. The report is saved in
`benchmarks/decomp/baselines/macos-arm64-host.json`. These small-fixture
results do not establish overall IDA Pro parity. The estimate remains 57.37%.

Pseudocode now flags instructions handled through opaque lifting fallbacks.
The MCP tool `lens_get_decompilation_quality` lists their addresses and
mnemonics for review. This count is a lower bound on uncertainty, since
modeled operations and types can also be approximate. A compiled x86 fixture
verified the warning and agent report. The estimate remains 57.37%.

x86 CPUID now captures the input leaf and subleaf once and represents all four
implicit output registers through a result record. A recompiled fixture checks
each output with a deterministic query stub. Actual values depend on the CPU.
The estimate remains 57.37%.

RDTSC and RDTSCP now capture one timestamp result and expose their implicit
register outputs, including the RDTSCP auxiliary value. Recompiled fixtures
verify each output using a deterministic helper. Real timestamps and CPU
ordering effects remain outside the pseudocode model. The estimate remains
57.37%.

Scalar pointee inference now recognizes commuted indexed addresses when the
scaled index precedes the base. Unit coverage checks matching and mismatched
strides. All 302 Rust tests passed. The estimate remains 57.37%.

Workspace sidebar submenu entries now show the active panel. Native macOS
assistant entries follow function context and plugin entries follow program
availability. Rust tests passed. Visual verification of native menu rendering
remains outstanding. The estimate remains 57.37%.

MCP window discovery now checks the source size and modification timestamp
captured when the binary was loaded. Replacing a binary at the same path
invalidates the old connection. Metadata stamps cannot detect changes that
preserve both values. The replacement regression and live launch smoke passed.
The estimate remains 57.37%.

BLSI, BLSR and BLSMSK now lift their bit expressions and defined flags.
A recompiled fixture checks carry, zero, sign and overflow conditions across
edge cases. Undefined parity is explicitly left unresolved. The estimate
remains 57.37%.

BZHI and BEXTR now recover width-aware bit expressions and defined flags.
Recompiled 32-bit and 64-bit fixtures check values and flag consumers across
boundary controls. BEXTR's undefined sign flag remains unresolved. All 303
Rust tests passed. The estimate remains 57.37%.

PEXT and PDEP now render with C helper definitions for bit extraction and
deposition. Recompiled 32-bit and 64-bit fixtures passed reference comparisons
for boundary and random masks. All 303 Rust tests passed. The estimate remains
57.37%.

A live Lens screenshot revealed clipping of the Analysis menu's final action
after heading styling changed. Popup sizing was adjusted and a second capture
showed the action. The MCP launch smoke now checks sidebar selection.
An attempted comparison using the installed IDA Free 9.4 executable exited
with "Cannot continue without a valid license." No paired IDA results were
produced. Native macOS menu rendering remains unverified. The estimate remains
57.37%.

Signed narrow-pointer inference now follows identical memory loads across
control-flow joins and drops conflicting definitions. The type benchmark
parser now finds function definitions after helper and record declarations.
Concurrent bridge creation uses a per-process sequence to avoid timestamp
collisions. All 305 Rust tests and six benchmark parser tests passed.
The remaining unsigned-load signature mismatch can be indistinguishable from
a signed load in machine code. The estimate remains 57.37%.

ARM32 ELF function discovery now reads EHABI exception index entries from
.ARM.exidx and PT_ARM_EXIDX. The smoke fixture recovers a hidden leaf
with section headers removed and separately with the program header disabled.
Tagged Thumb entries are skipped in ARM mode. Mixed-mode decoding remains
limited. All 305 Rust tests passed. The estimate remains 57.37%.

ARM ELF objects now apply ARM-state branch, MOVW/MOVT and PREL31
relocations. A compiled fixture verifies the resulting instruction targets,
data address and exception-index reference. Interworking and range-extension
veneers remain unsupported. The implementation follows the
[ARM ELF ABI](https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst).
All 305 Rust tests passed. The estimate remains 57.37%.

Thumb-only ELF images with mapping symbols now select Thumb decoding.
Thumb-2 calls, wide jumps and MOVW/MOVT object relocations are applied,
including PC-relative MOV forms. A compiled fixture checks forward and backward
branches and a nonzero data addend. Interworking, veneers and mixed-mode decoding
remain limited. The [ARM ELF ABI](https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst)
provides the encoding definitions. All 305 Rust tests passed. The estimate
remains 57.37%.

Thumb conditional wide branches and 16-bit branches now support ELF object
relocations. The compiled fixture checks targets and rejects an out-of-range
short branch without changing its instruction. All 305 Rust tests passed.
The estimate remains 57.37%.

The live MCP window bridge now supports dismissing workspace menus without
activating an item. The launch smoke checks submenu dismissal and repeated
closure. The live launch smoke and all 305 Rust tests passed. The estimate
remains 57.37%.

GNU `.gnu_debugaltlink` companions now supply supplementary DWARF strings
and DIE references when the companion build ID matches. Nested references
are resolved in the supplementary unit context, with cached unit headers.
The ELF fixture checks recovered return types and rejects a mismatched build
ID. DWARF 5 `.debug_sup` discovery remains unsupported. All 306 Rust tests
and the GNU debug-link and debug-alt-link fixtures passed. The estimate
remains 57.37% pending broader reassessment.

DWARF 5 `.debug_sup` discovery now supports supplementary files named by
absolute or relative paths. The reader checks object format, byte order,
word size, supplementary flags and matching identifiers. Empty identifiers
are allowed by the [DWARF 5 specification](https://dwarfstd.org/doc/DWARF5.pdf#page=212),
so files without identifiers cannot be authenticated by this mechanism.
The ELF fixture checks supplementary strings, DIE references and identifier
rejection. All 307 Rust tests and debug-link fixtures passed. Estimated
parity remains 57.37% pending broader reassessment.

Imported DWARF partial units now contribute record layouts to the type
library, including units in supplementary objects. Traversal tracks visited
units and limits recursion for malformed cycles. The ELF fixture checks
field offsets and sizes, repeated imports, and a cyclic import. All 307 Rust
tests and debug-link fixtures passed. Estimated parity remains 57.37%.

Desktop menus, the command palette and the live menu API now share action
shortcut lookup. Sidebar shortcuts reflect user settings in all three, and
native macOS sidebar menu items receive the configured accelerators. The live
launch smoke checks reported sidebar shortcuts. All 308 Rust tests passed.
Estimated parity remains 57.37%.

A recompiled x64 conditional-move benchmark exposed missing zero extension
for 32-bit destinations followed by 64-bit arithmetic. The lifter now
preserves that extension. The benchmark covers ten conditions and three
operand widths with boundary values. All 308 Rust tests and the partial
register and signedness regressions passed. Estimated parity remains 57.37%.

The x64 lifter tracks 32-bit GPR writes within each block and applies zero
extension when a subsequent instruction reads the full register. Eager casts
caused signedness and callback regressions, so the final implementation uses
lazy casts. The full source-known corpus passed with this approach. A new
recompiled benchmark checks moves, addition, subtraction, XOR and multiply
at integer boundaries. All 308 Rust tests passed. Cross-block propagation of
this fact remains limited. Estimated parity remains 57.37%.

x64 zero-extension tracking now propagates through the CFG using intersection
at joins. When incoming paths disagree, a backward full-width-use analysis
materializes zero extension on the appropriate predecessor edges. Uniform
joins retain the fact without changing edge expressions. The benchmark checks
both uniform and mixed-width joins. A switch regression exposed excessive
edge casts, which were removed for uniform joins. The full source-known suite
and all 308 Rust tests passed. Estimated parity remains 57.37%.

Memory address construction now applies tracked x64 zero extension to both
base and index registers. Recompiled LEA fixtures check high-bit inputs for
both forms. The full source-known corpus and all 308 Rust tests passed.
Estimated parity remains 57.37%.

Split DWARF 4 and 5 `.dwo` files are now discovered from skeleton units.
Lens checks DWO IDs, copies relocated skeleton attributes, and recovers
function prototypes and record layouts from matching companions. A compiled
multi-unit fixture checks address bases, missing files and mismatched IDs.
The [DWARF 5 specification](https://dwarfstd.org/doc/DWARF5.pdf#page=219)
describes the skeleton identity field.
All 308 Rust tests and split, supplementary and debug-link fixtures passed.
Estimated parity remains 57.37% pending broader reassessment.

Packaged `.dwp` files are discovered beside the executable when loose
companions cannot satisfy a skeleton. The CU index selects the matching
contribution and the parent supplies relocated address bases. A two-unit
DWARF 5 fixture checks distinct types, shared string offsets and missing
packages. The fixture constructs the package from compiler-generated units.
Package type signatures are resolved through the TU index on demand.

DWARF type signatures now resolve through a lazily built index of DWARF 4
`.debug_types` and DWARF 5 type-unit headers. Declaration signatures
supply the complete type name and size, and legacy type units contribute
record layouts. The compiler-generated C++ fixture checks signatures and
field offsets for both versions. Package TU lookup is covered by the additional split C++ fixture.

The strict source-known suite passed on ARM64 and x86-64 after the
type-unit changes. The in-window Sidebar submenu now expands for longer
lists. A live window screenshot confirmed the final Bookmarks entry is
visible at the tested window size. The MCP launch and navigation smoke
test also passed. These targeted fixes do not establish a new overall
parity percentage. The estimate remains 57.37%.

The packaged type-unit reader resolves signatures through the TU index,
imports referenced layouts and follows nested signature references. Compiler
generated DWARF 4 and 5 fixtures check recovered prototypes and fields.
Removing the TU index verifies that unresolved signatures remain unresolved.

C++ namespace and enclosing-record scopes are preserved in recovered type
names. Signature references to type units carry scope information across
declarations, including nested types in packages. Compiler-generated tests
cover same-named records with distinct layouts, nested records, DWARF 4/5,
and both inline and separate type units. Packaged tests also cover namespaces.
These targeted improvements leave the provisional estimate at 57.37%.

The x86 decompiler now models the x87 stack for scalar loads, stores,
arithmetic, exchange, sign and square root. Stack depth is propagated across
control-flow edges and conflicting shapes remain opaque. A guarded compiler
pattern recovers truncating integer conversions through the x87 control word.
Read-only two-way floating tables can become conditional expressions.
The x87 benchmark recompiles recovered C and checks x86-64 extended precision
and i386 scalar functions at O0 and O2. Other x87 instructions, arbitrary
control-word changes, exception behavior and precision-mode changes remain
unmodeled. The provisional estimate remains 57.37%.

The x87 lifter also recovers flag-setting comparisons and guarded legacy
status-word/SAHF sequences. It captures operands before stack changes and
models unordered comparisons in branch conditions. Behavioral fixtures
recompile recovered C for ordered and unordered inputs, signed zero and
infinity, including comparisons carried across a jump. i386 and i686
compiler targets pass at O0 and O2. Legacy status-word sequences are
recognized only when the status register is dead and the consumed flags
can be represented. Floating-point exceptions and arbitrary status-word
manipulation remain unmodeled. The provisional estimate remains 57.37%,
7.63 percentage points short of the 65% target. This is a weighted feature
estimate, with no licensed IDA head-to-head measurement.

Scalar x86 square-root lifting now selects the final source for VEX
instructions and uses the appropriate float or double square-root function.
Scalar input inference excludes the VEX upper-lane merge operand. A
recompiled fixture checks both instruction forms and precisions with NaNs,
infinities and signed zero. This targeted correction leaves the provisional
weighted estimate at 57.37%.

DWARF records with unnamed padding bitfields now retain their named field
layouts. Unnamed zero-width alignment barriers and nonzero padding remain
in the displayed declaration without becoming addressable fields. An
explicit DWARF fixture exercises both forms, alongside the existing packed
bitfield, type-unit and namespace tests. All 308 Rust tests passed.
The provisional weighted estimate remains 57.37%.

The x64 return inference now uses zero-extension evidence across CFG edges,
requiring it on every returning path. This corrects narrow return signatures
when the final return block contains no register write. Reused pointer
argument registers also receive explicit scalar conversions when a narrow
return is established. The strict corpus and 333 Rust tests passed.

The array-loop behavioral fixture passes lower-bound, count and sum at
O0–O2 on both architectures. x64 registers used as scaled indices retain an
integer representation even when a later block uses them as addresses.
The fixture now runs in the strict corpus.
These changes do not warrant a weighted rating increase.

On AArch64, a pointer passed in X0 and overwritten by a proven narrow
result now has a separate incoming parameter and scalar working register.
This avoids rendering count and sum accumulators as pointer arithmetic.
The array-loop fixture exercises both cases with full-width input values.

DWARF tagged variants now resolve discriminator signedness before reading
variant values, even when the discriminator follows the variants. Unit-local
references encoded as section-relative addresses are also accepted. Synthetic
tests cover an unsigned high-bit label in a later compilation unit.

RISC-V ELF objects now apply local branch, jump, call, absolute high/low,
and paired PC-relative high/low instruction relocations, including compressed
branches and jumps. The new smoke test compares relocated instruction bytes
with LLVM's unrelaxed linker using compiler-assembled objects. GOT and
linker relaxation remain unsupported. The weighted estimate stays 57.37%.
The comparison covers both RV32 and RV64, including integer and floating
loads and stores.
RISC-V branch and jump targets now use decoded PC-relative immediates,
including compressed and backward branches. Standard adjacent AUIPC/JALR
calls are resolved for function discovery, cross-references, call-site
reporting and pseudocode. The smoke checks these targets against the
relocated object.

RISC-V LUI, compressed LUI and AUIPC now sign-extend their 32-bit upper
immediates on RV64 and wrap at XLEN on RV32. Numeric values that happen
to equal a symbol address remain numeric during register evaluation.
The new behavioral fixture recompiles boundary cases for both XLENs.

RISC-V integer division and remainder now render guarded C expressions
for zero divisors and signed overflow. RV64 word operations explicitly
sign-extend their 32-bit results. The behavioral fixture covers signed and
unsigned operations at both XLENs, including word forms, with boundary inputs
and recompiled O0/O2 output.

Anonymous C/C++ struct and union members now promote their nested fields
into the containing DWARF record layout. Recursive offsets and bitfield
positions are retained, including overlapping union members. Ambiguous
field selection remains conservative. The declaration renderer preserves
anonymous aggregates. Compiler-generated DWARF 4/5 fixtures passed on both
byte orders, alongside the padding, packed-bitfield, type-unit and namespace
fixtures and all 308 Rust tests. The provisional estimate remains 57.37%.

The live MCP bridge now exposes the current basic block and its analyzed
predecessors and successors. Agents can follow a successor in the window's
graph view with a check that the current block still matches. The launch
smoke test covers automatic opening, valid navigation, stale block rejection
and invalid target rejection. All 308 Rust tests passed. The provisional
weighted estimate remains 57.37%.

Named members with anonymous struct or union types now reference distinct
recovered layouts. Anonymous type identities use DWARF unit and DIE
identifiers, including split-unit IDs and type signatures where available.
The declaration renderer preserves inline anonymous types. The compiler
fixture checks nested members and unions on DWARF 4/5 in both byte orders.
The provisional weighted estimate remains 57.37%.

A dedicated Mach-O code-section discovery benchmark now reports entry
precision and recall at O0, O1, O2, O3 and Os, with symbols, stripped symbols,
and stripped function-start metadata. In the last mode ARM64 initially found
16 of 22 entries at optimized levels. A guarded short-leaf heuristic following
returns or known indirect tail branches raised this to 22 of 22 with zero
extra entries in this fixture. The benchmark gates precision and recall and
runs in the strict suite. This small, deliberately isolated corpus cannot
establish general function discovery accuracy. The weighted estimate remains
57.37%.

Scalar x86 FMA3 now recovers fused float and double operations for the
132, 213 and 231 operand orders, including negated products and subtraction.
The fixture recompiles all 24 variants and checks fused rounding, signs,
infinities and NaNs against the host math library. Packed FMA remains
represented by vector intrinsics. The provisional estimate remains 57.37%.

CodeView import now retains packed bitfield layouts using the byte span
occupied by each field. Unsigned primitive spellings also resolve to their
Windows ABI sizes. Linked x86 and x64 PDB fixtures check packed and mixed
allocation units. The new span unit test brings the Rust total to 309.
The provisional weighted estimate remains 57.37%.

CodeView base-class references now resolve forward declarations to complete
class field lists using unique names when available. Ambiguous definitions
remain unresolved. Linked x86/x64 fixtures cover inherited fields and
same-named classes in separate namespaces. All 309 Rust tests passed.
The provisional weighted estimate remains 57.37%.

CodeView enum recovery now uses Windows integer sizes for signed and
unsigned primitive spellings, and skips forward enum records. Linked PDB
fixtures check signed and unsigned 8-bit values on x86 and x64. All 309
Rust tests passed. The provisional weighted estimate remains 57.37%.

### Latest reassessment

The weighted sum remains 57.37% (57.4% rounded), 7.63 percentage
points below the 65% target. The current category contributions are
7.30 + 13.70 + 14.20 + 5.80 + 5.77 + 6.80 + 3.80.
The latest menu correction reserves space for the last popup rows and
submenus. Menu previews were reviewed on macOS, all 309 Rust tests passed,
and the live MCP automatic launch and navigation smoke test passed.
These targeted fixes do not justify a separate increase in the category
ratings. The estimate remains subjective and lacks a licensed IDA
head-to-head benchmark.

C++ DWARF globals now retain namespace and static-member scopes, including
definitions referencing a declaration in another scope. Where an existing data
symbol uses Itanium mangling, the imported source spelling is displayed.
The scoped-global fixture passed on ARM64 and x86-64 macOS and is included in
the analysis workflow. All 309 Rust tests passed. This targeted improvement
leaves the provisional weighted estimate at 57.37%.

DWARF function prototypes now preserve C++ class and namespace scopes through
declaration references. The MCP signature response exposes the declared name
alongside the display name and address. Overloads remain distinguished by
address. The new scoped-function fixture passed on both macOS architectures
and is in CI. The strict decompiler suite and all 309 Rust tests passed.
The provisional weighted estimate remains 57.37%.

The live menu bridge now supports focusing an enabled item without executing
it. Workspace state reports the focused menu and item path, including nested
items. The launch smoke test checks top-level and nested focus, invalid item
rejection and unchanged views. Logical widget focus is reported even when
the OS window is in the background. All 309 Rust tests passed. The provisional
weighted estimate remains 57.37%.

The x86 signed lookup-table inference now handles an explicitly zero-extended
index in the address expression. The guarded read-only table check still
requires bounded mixed-sign entries. The source-known x86-64 O2 fixture
improved from 20/22 to 21/22 exact signatures. The unsigned-load signature
remains ambiguous without a signedness-sensitive operation. The lookup
recompilation test is now included in the strict suite, which passed along
with all 309 Rust tests. The provisional overall estimate remains 57.37%.

Guarded signed x86 lookup returns now emit a local constant array with
recovered entries and indexed access. The recognizer requires a bounded
index, a nonwritable nonexecutable segment and consistent table contents.
The recompilation fixture checks the emitted array values and sampled
behavior without substituting an external table. The strict suite and all
309 Rust tests passed. The provisional estimate remains 57.37%.

Unsigned and general bit-pattern lookup tables now also emit local constant
arrays with exact uint32 values. Signedness remains heuristic for small
mixed-sign tables. The strict suite passed before the final isolation guard,
which rejects other memory operations in the function; the lookup fixture
and all 309 Rust tests passed after that guard. The provisional estimate
remains 57.37%.

ARM64 now reconstructs guarded signed and unsigned 32-bit lookup arrays,
including Mach-O header-relative bases. The ARM64 memory lifter also retains
SXTW and UXTW address extensions before scaling. Compiled behavioral fixtures
cover negative signed indices and unsigned indexing. Both architectures'
lookup recompilation checks, the full strict suite and all 309 Rust tests
passed. The provisional weighted estimate remains 57.37%.

Open a program now uses an in-window file browser. The dialog bridge exposes
the current directory and up to 200 entries and supports path entry, folder
navigation and opening a file. Switching files publishes a new window bridge
and leaves a notice on the previous one so the agent can reconnect with
lens_open_binary. The live launch smoke checks switching and reconnecting to
the same window. All 309 Rust tests passed. Other native file dialogs remain
outside the dialog bridge. The provisional estimate remains 57.37%.

Project saving, project file selection and the File export commands now use
the in-window browser. The dialog bridge exposes these operations to agents.
Saving an existing destination requires explicit replacement. New files are
created without replacing an intervening file. The live launch smoke verifies
project saving, overwrite rejection and confirmation, and notes export.
Other native dialogs remain outside the bridge. All 309 Rust tests passed
before adding the project overwrite assertions. The provisional weighted
estimate remains 57.37%, since this workflow improvement has no independent
comparative measurement.

Names and notes import now uses the in-window browser and is available through the dialog bridge. The live smoke test also exercises opening an exported notes file for import.

Forward merge propagation now carries matching pure temporary expressions
through multiple blocks, intersecting incoming paths and invalidating values
when their inputs change. Back edges are excluded and work is bounded.
A regression test covers both propagation and an input overwritten on one
path. All 310 Rust tests and the strict ARM64 and x86-64 corpus passed
(44/44 structural and 46/46 source type checks per architecture).
The provisional weighted estimate remains 57.37%. The added coverage does
not establish a broader IDA comparison.

DWARF import now represents explicit fixed-offset Rust tagged variants
using an enclosing record, overlapping payload views and a discriminator
enum. The compiler-generated fixture checks payload offsets, empty variants
and signed and unsigned discriminants at O0, O1 and O2. Dynamic locations,
niche encodings and variants without explicit discriminants remain unsupported.
The new fixture is included in CI. All 310 Rust tests, selected DWARF smoke
tests and the strict ARM64 and x86-64 corpus passed. The provisional weighted
estimate remains 57.37%, pending broader comparative evidence.

Raw binary selection and comparison-file selection now use the in-window
browser, including from the hex and comparison tools. The MCP dialog bridge
exposes both. The live smoke opens the comparison picker and loads a raw
fixture; it does not verify completed comparison results. All 310 Rust tests
passed. The provisional estimate remains 57.37%.

The live comparison bridge now starts a local comparison and returns paginated
function differences. Results continue to update when the panel is closed and
are cleared when the active program changes. The live smoke completed a
comparison, checked pagination and reopened the panel. All 310 Rust tests
passed. The provisional weighted estimate remains 57.37%.

x86 packed-integer operations now preserve integer vector register and
memory types at 128, 256 and 512 bits. Moves alone do not establish an
integer interpretation. A recompiled x86 fixture checks 32-bit lane addition,
including wraparound. All 311 Rust tests and the strict ARM64 and x86-64
corpus passed. Mixed floating/integer register use retains the floating view.
The provisional weighted estimate remains 57.37%.

Rust variants with one default case now retain their payload views and
explicit discriminant values. The discriminator stays a raw integer view
when other bit patterns select the default. Compiler-generated Option<&u32>
fixtures cover O0, O1 and O2. Dynamic locations remain unsupported. All 311 Rust tests, selected DWARF smokes and the strict corpus
passed. The provisional estimate remains 57.37%.

Stores now reuse a value snapshot when freezing an aliased expression.
Legacy packed-integer operations propagate their vector view to loads and
stores, allowing stripped x86 functions to infer vector pointer parameters.
The recompiled fixture checks lane behavior, a single addition and all three
pointer types. All 311 Rust tests and both strict architecture suites passed.
The provisional weighted estimate remains 57.37%.

Program comparison now requires unique normalized instruction bodies for
unnamed or renamed matches. x86 named relative references are normalized
while immediate constants and unresolved references remain significant.
Other architectures initially used exact instruction bytes for body matching. Tests
cover changed constants, renamed functions and relocated named calls.
All 313 Rust tests and the live MCP comparison smoke passed.
The provisional weighted estimate remains 57.37%.

ARM64 body matching also normalizes internal and named branch targets for
B/BL, conditional branches, compare branches and test branches. Other
instruction bits remain significant. A relocation regression test covers
named branches. All 314 Rust tests and the live MCP automatic launch and
navigation smoke passed. The provisional weighted estimate remains 57.37%.

ARM32 signed bit-field extraction now sign-extends from the extracted
field's actual width. A cross-compiled ARM fixture recompiles recovered C
and checks signed and unsigned fields at four widths and offsets, including
full-width fields and negative boundaries. The fixture passed along with
all 314 Rust tests. The provisional weighted estimate remains 57.37%.

ARM64 extended register operands now retain their left shifts after sign
or zero extension. Rotated logical operands retain the rotation. A compiled
behavioral fixture checks 21 combinations against boundary values. The new
fixture and all 314 Rust tests passed. The provisional estimate remains 57.37%.

Shared workspace and context menu rows now have more space for labels and
shortcuts, with slightly larger section headings. The component preview
renders the complete context menu without its scroll container. Light and
dark macOS previews were inspected. All 314 Rust tests and the live MCP
automatic launch/navigation smoke passed. Native menus and other desktop
platforms still need visual review. The provisional estimate remains 57.37%.

DWARF variant import now accepts discriminant lists with signed or unsigned
labels and bounded ranges, for both fieldless enums and fixed-offset payloads.
Ranges are expanded into individual enum values, up to 256 per list.
Malformed, overlapping and larger ranges are rejected. Synthetic DWARF tests
cover both layouts and malformed encodings. The Rust variant smoke passed.
The provisional estimate remains 57.37%.

DWARF integer signedness now resolves through typedefs, qualifiers and
enumeration underlying types, with a bounded recursion depth. This applies
to discriminant lists and unsigned enum constants. Synthetic DWARF tests
cover a qualified typedef chain and high-bit constants. All 318 Rust tests
and the Rust variant smoke passed. The provisional estimate remains 57.37%.

DWARF import now retains packed bit fields spanning nine bytes, including
64-bit fields starting mid-byte. The existing value reader supports these
storage spans. A compiler-generated ARM64 and x86-64 fixture verifies the
complete layout. Both fixtures, anonymous aggregate smoke and all 318 Rust
tests passed. The provisional estimate remains 57.37%.

Pointer target resolution now consumes exactly one pointer level even when
the pointee is a pointer typedef. A unit regression checks nested expression
types, and compiled DWARF-backed fixtures check behavior on ARM64 and x86-64
at O0 and O2. All 319 Rust tests and the full strict corpus passed.
The provisional estimate remains 57.37%.

MCP now exposes lens_list_windows before a binary is selected. It reports
live private Lens windows with their file, slice, process and navigation
metadata. lens_open_binary can reuse the selected window. The live launch
smoke verified empty and connected window discovery. All 319 Rust tests
passed. The provisional estimate remains 57.37%.

ARM64 BICS now retains shifted operands and updates NZCV. ANDS and TST
also model logical NZCV and preserve shifted operands. Wide flag inputs
retain their 64-bit type. A recompiled fixture passed 120 combinations of
width, operation, shift and condition. All 319 Rust tests and the operand
modifier smoke passed. The provisional estimate remains 57.37%.

ARM32 logical instructions now retain overflow and model shifter carry
for immediate and register shifts, including overshifts and zero counts.
ARM-mode rotated immediate encodings are expanded from the instruction
bits and preserve or update carry as encoded. Thumb immediate carry remains
unknown. The cross-compiled behavioral fixture, mixed-mode smoke, bit-field
smoke and all 319 Rust tests passed. The provisional estimate remains 57.37%.

### Reassessment after Thumb immediate decoding

The weighted source estimate remains 57.37%, or 7.63 percentage points
below the 65% target. The seven category ratings above are unchanged.
All 319 Rust tests passed. A compiled Thumb-2 probe still produced opaque
lifting fallbacks and incomplete pseudocode, so it does not support additional
decompiler credit. Thumb immediate decoding needs an end-to-end behavioral
regression before receiving credit. No licensed IDA Pro comparison was run.

Thumb MOVS now lifts its result and updates N and Z while retaining V
and handling the encoded carry behavior. The Thumb-2 immediate decoder
covers replicated and rotated literals. A cross-compiled fixture recompiles
recovered C and checks carry for eight patterns with both incoming carry
values. It is included in the strict corpus. The full strict corpus and
all 319 Rust tests passed. Thumb IT-block predication remains unverified.
The provisional estimate stays at 57.37%, with 7.63 points remaining.

Thumb IT blocks now lift supported register operations, simple loads and
non-writeback stores conditionally. Implicit flag updates on supported
16-bit instructions are suppressed in IT blocks. Explicit ARM32 shifts
also use the shared barrel shifter and carry calculation. The compiled
fixture covers then/else paths, flag preservation, shifts and skipped null
memory accesses. IT-controlled branches, calls and complex writeback remain
unsupported. All 320 Rust tests and the focused fixtures passed. The strict
corpus passed during this iteration before the final shift changes.
The provisional estimate remains 57.37%.

Thumb IT direct branches and returns now retain their predicates in the
control-flow graph. Conditional returns preserve the fallthrough edge, and
unchanged incoming return values are recovered when another path establishes
a value return. The compiled fixture checks both paths. Conditional calls
and complex writeback remain incomplete. The full strict corpus, all 320
Rust tests, focused Thumb and mixed-mode fixtures, and the live MCP
automatic-window/navigation smoke passed. The final bounded IT scan change
also passed the focused Thumb fixtures. The provisional estimate remains
57.37%, with no direct licensed IDA Pro comparison.

Thumb IT calls now retain their predicate and preserve the skipped path's
register state for nonreturning calls. Compiled fixtures check call side
effects, return values and conditional noreturn discovery. Other
caller-clobbered register values remain conservative after returning calls.

Long workspace, submenu and listing context menus now show a styled scroll
bar. The app's light compact and dark preview renders were inspected.
All 320 Rust tests, the strict corpus, focused Thumb checks and live MCP
window smoke passed during this iteration. The provisional estimate remains
57.37%, pending a broader comparative benchmark.

Conditional-return expressions now participate in type evidence collection,
including signedness, pointee widths, record fields, pointer hints and
address escapes. A unit regression checks evidence from both the predicate
and the returned value. All 321 Rust tests pass. The weighted estimate
remains 57.37% because this fix has no measured category-wide effect.
A direct comparison attempt with the installed IDA Free 9.4 exited with
a license error, so licensed IDA parity remains unverified.

Thumb IT blocks now support immediate pre-index and post-index writeback
for scalar loads and stores with distinct non-stack base and data registers.
The base changes only when the predicate passes, and skipped accesses remain
lazy. Compiled fixtures cover post-index loads, base updates and pre-index
stores, including a skipped null load. Stack bases, register-indexed writeback
and overlapping registers remain unsupported in this path.
All 321 Rust tests and the full strict corpus passed. The source estimate
remains 57.37%, with 7.63 points remaining.

Conditional pointer arithmetic now restores pointer casts around rendered
byte-offset expressions, avoiding mixed pointer/integer conditional operands
in recovered C. The Thumb writeback fixtures compile without the previous
warnings. All 322 Rust tests and the full strict corpus passed.
The provisional estimate remains 57.37%.

DWARF source variables now retain supported location-list entries when
optimized storage changes. The MCP tool `lens_get_debug_variables` exposes
source names, types, register or frame locations and address ranges, with
optional instruction-address filtering and pagination. Unsupported expressions
are omitted. Locations without explicit ranges are not scoped to lexical blocks.
These records remain separate from decompiler variable annotations, since
register reuse cannot safely be represented by one global name. PDB location
lists are outside this implementation.
The optimized ELF MCP smoke, DWARF type, split and package smokes, window
discovery smoke, all 322 Rust tests and the full strict corpus passed.
The provisional parity estimate remains 57.37%.

The function outline now displays DWARF source variables, their types and
recorded storage ranges. Range buttons navigate to the corresponding code.
Agents can expand the section or a specific name-sorted variable through
`lens_set_workspace` and verify the resulting indices in app state. The live
window smoke exercised this interaction on optimized ELF, and the light
outline rendering was inspected. All 322 Rust tests passed. The provisional
estimate remains 57.37%.

CodeView optimized locals now expose supported PDB register, register-relative
and frame-relative location ranges in the same debug inspector and MCP tool.
Address gaps are removed from the reported ranges. x86 virtual-frame locations
remain explicit because resolving them requires FPO metadata. Subfield and
program-based location expressions remain unsupported. These records are for
inspection and do not assign global decompiler variable names.
The record layout follows [LLVM's CodeView mappings](https://github.com/llvm/llvm-project/blob/main/llvm/lib/DebugInfo/CodeView/SymbolRecordMapping.cpp).
Linked optimized x86 and x64 PDB fixtures passed, as did the DWARF window smoke,
all 322 Rust tests and the full strict corpus. The provisional estimate remains
57.37%.

PDB frame locations now inform decompiler local names and types when all
observed direct frame accesses fall within the source variable's recorded
ranges. An initializing store immediately before a range is also accepted.
Conflicting slot names and address-taking remain conservative. Windows x86
CodeView register numbering was corrected. The x86 lifter now tracks
frame pointers established with LEA and distinguishes positive frame offsets.
Linked PDB fixtures recompiled recovered C and checked results and side effects
on x86 and x64. Biased-frame assembly fixtures also passed on both targets.
All 322 Rust tests and the full strict corpus passed. The provisional estimate
remains 57.37%.

Loop exits can now be recovered through work-free jump trampolines inside
natural loops, with checks for external entries. Conditional rendering preserves
literal comparisons and simultaneous register definitions. Shared ARM64
epilogues can return a register defined on all incoming paths.

The new loop fixture recompiles recovered C and compares 700 input pairs per
architecture and optimization level on ARM64 and x86-64 at O0, O1 and O2.
All 322 Rust tests and the full strict corpus passed. This targeted regression
does not justify a separate parity weight increase. The provisional estimate
remains 57.37%, with 7.63 points to the target.

Workspace menus now use a shared set of action icons with consistent spacing.
Submenus reserve additional space for their rows and headings. Live light-theme
menu and submenu rendering was inspected through the MCP window capture.
The automatic launch and navigation smoke passed on retry after one submenu
opening timeout. All 323 Rust tests passed. The native macOS menu bar remains
system-rendered. The provisional estimate remains 57.37%.

The live MCP listing now supports stepping by contiguous analyzed instruction
boundaries in either direction. A cursor guard rejects stale requests at the
window before navigation. The live smoke checked forward and backward steps,
stale cursors and invalid counts. All 323 Rust tests passed. This targeted
workflow improvement leaves the provisional 57.37% estimate unchanged.

Debug-described fixed scalar stack arrays now merge consecutive frame slots
into one array when their observed widths match and no other slots overlap.
Indexed x86 frame operands retain their frame-relative base. Wide stores,
conflicting slots and explicit type overrides keep the raw representation.
The new fixture recompiles recovered indexed reads and writes on ARM64 and
x86-64 and compares their results with source. All 323 Rust tests and the
full strict corpus passed. The provisional parity estimate remains 57.37%.

Stripped functions can now infer fixed stack arrays from explicit power-of-two
index masks and matching consecutive scalar slots. Inference uses unsigned
storage types and marks the result as a fallback. Escaped addresses, overlapping
slots, conflicting extents and explicit type overrides prevent merging.
The new source-known fixtures recompile indexed reads and writes on ARM64 and
x86-64 and reject unbounded and escaped cases. All 323 Rust tests and the
full strict corpus passed. The provisional estimate remains 57.37%.

Bounded stack-array inference also accepts sparse bit masks such as `i & 5`.
It still requires all inferred slots to be contiguous and free of overlaps and
escaped addresses. Source-known fixtures check reads and writes by recompiling
the recovered C and comparing behavior on ARM64 and x86-64. MCP type edits now
accept fixed array declarations and preserve the recovered element width and
count. The smoke test checks applying, rejecting and removing an override.
These targeted checks provide evidence of improvement without establishing
whole-product IDA equivalence.

Multidimensional stack accesses can also start from a later fixed coordinate
when dynamic indices use distinct axes. Fixed-array type edits preserve shape
and element width in the window and MCP. The matrix fixture checks later rows
and columns, recovered behavior, and accepted and rejected type edits.

Frame recovery resolves array typedef chains and retains nested dimensions,
including arrays declared using a row typedef. The Rust suite and strict corpus
passed with the updated implementation.

Pointer to array indexing now recognizes wide scaled indices and common
optimized multiplication patterns. Casts that narrow intermediate arithmetic
are preserved. The pointer array fixtures recompile recovered reads and writes
on ARM64 and x86-64 at O0 and O2. All 323 Rust tests and the full strict corpus
passed after this change.

Pointer to array recovery also handles byte elements whose final index has
no multiplication in the address calculation. The pointer array fixture now
checks byte reads and writes across both architectures at O0 and O2.

Debug-described rectangular scalar stack arrays now retain up to four dimensions
when their complete frame storage can be matched without overlaps. Indexed
addresses with independently scaled axes are rendered as multidimensional
accesses. Byte-address arithmetic also preserves pointer units when the base
escapes into a temporary. New ARM64 and x86-64 fixtures recompile recovered
matrix reads and writes and compare results across input ranges. All 323 Rust
tests and the full strict corpus passed. These checks cover targeted cases and
do not establish whole-product IDA equivalence.

Arrays of records with multidimensional members can now render independent
record and member indices together when their strides are distinct. The
renderer still checks the machine access width against the declared field.
The pointer-array fixture recompiles record-member reads and writes on
ARM64 and x86-64 at O0 and O2. This targeted improvement leaves the
provisional weighted estimate at 57.37%.

DWARF one-dimensional padded arrays now retain element types through
explicit-layout records when the stride and declared total extent agree.
Synthetic DWARF tests cover contiguous, padded and inconsistent layouts.
Multidimensional padded arrays and unknown extents retain the byte fallback.
The provisional weighted estimate remains 57.37%.

Multidimensional DWARF arrays now retain independently padded axes using
nested explicit-layout records. The importer validates each stride and
the total extent before creating the records. Synthetic DWARF tests cover
inner padding, outer padding, both, and inconsistent layouts. Unknown or
inconsistent extents retain the byte fallback. The weighted estimate remains
57.37%.

Boolean comparisons against zero and one now simplify when the operand
is known to produce a boolean. Conditional boolean values can render as
short-circuit expressions with the same evaluation order. The new
behavioral fixture recompiles four functions and compares 1,331 input
triples per function on ARM64 and x86-64 at O0, O1 and O2. This targeted
recovery improvement leaves the provisional 57.37% estimate unchanged.

Dereference type inference now checks the machine load width against the
declared pointee size in both expression inference paths. Partial-width
loads retain a storage-width type. Pointer sizes come from the target ABI
or a recorded pointer typedef when available. The weighted estimate
remains 57.37%.

The MCP server now exposes paginated pseudocode lines with recorded
instruction addresses when available. Agents can navigate to those addresses
in the live listing. The smoke test checks pagination, generated lines,
address mappings and text against the CLI output. This workflow improvement
leaves the provisional weighted estimate at 57.37%.

AArch64 unsigned division followed by a matching multiply-subtract now
recovers a guarded remainder. Loop latches snapshot their test before
simultaneous register updates when required. Shared returns can preserve
the incoming X0 on one path and a computed X0 on another. Full-width incoming
register evidence also preserves 64-bit parameter widths. The Euclidean
loop fixture compares 32-bit and 64-bit results against source at O0, O1
and O2, including boundary values and deterministic random inputs.
The provisional weighted estimate remains 57.37%.

ELF relocatable PIC objects on x86-64 and AArch64 now receive an
analysis-only GOT. The loader applies x86-64 GOTPCREL and AArch64
ADR_GOT_PAGE/LD64_GOT_LO12_NC relocations to these slots. Defined
symbols point to their mapped addresses. Unresolved imports retain
zero-valued slots and their names. Compiler-generated O0 and O2 fixtures
check instruction targets and slot contents, including unrelaxed x86-64
GOTPCREL. This does not perform runtime dynamic linking. The provisional
weighted estimate remains 57.37%.

Clang can omit the byte size of the DWARF unspecified type
`decltype(nullptr)`. Lens now retains its name and uses the target
pointer width for this specific C++ type when no size is provided.
The compiler-generated type fixture verifies that records containing
it retain their layout. Other unspecified types remain unsized unless
the producer supplies a size. The weighted estimate remains 57.37%.

Trailing C flexible array members now preserve the containing DWARF
record's fixed layout and unsized array type. The importer accepts a
single dimension with absent bounds and rejects subsequent instance
members. A DWARF 4/5 fixture checks fixed and flexible layouts, then
recompiles and executes the recovered indexed read. Dynamic bounds
remain unresolved. The weighted estimate remains 57.37%.

Optimized DWARF composite locations now retain ordered pieces, bit
sizes, source bit offsets and supported register or frame locations in
the debug inspector and MCP. Unsupported or unavailable pieces remain
explicitly unknown. Composite locations are excluded from single-slot
decompiler naming. A compiler-generated optimized fixture verifies
register pieces, and unit tests cover bit pieces and unavailable ranges.
The weighted estimate remains 57.37%.

DWARF literal stack values and implicit values up to eight bytes now
retain their value and representation width in the debug inspector and
MCP, including inside composite locations. Numeric expressions without
value semantics remain unresolved. Unit tests cover signed values,
target widths and byte order. The optimized fixture verifies constant
pieces alongside register pieces. The weighted estimate remains 57.37%.

Optimized integer variables described by DW_AT_const_value now appear
in the debug inspector and MCP with their declared bit widths. The
importer resolves integer typedefs and qualifiers, preserves unsigned
64-bit values, and leaves unsupported types unresolved. The compiler
fixture checks both a 32-bit constant and a high-bit unsigned value.

Masked right shifts with a nonnegative mask and enough trailing zero
bits now normalize to a shift followed by a mask. The rewrite preserves
one evaluation of the source expression. Unit tests cover arithmetic
and logical shifts, excluded masks and calls. The weighted estimate
remains 57.37%.

Expression purity checks now recurse into member bases and aggregate
initializers. This prevents simplification from dropping calls or memory
reads nested in these expressions. Regression tests cover both observable
and pure operands. The weighted estimate remains 57.37%.

x86 XADD now recovers register and memory exchanges with addition,
arithmetic flags and locked memory operations using an atomic fetch-add.
Typed atomic addresses also supply pointer-width evidence. A COFF
fixture recompiles recovered functions and checks old values, updated
memory and carry across boundary inputs. Locked operations are rendered
with sequentially consistent atomics. The weighted estimate remains 57.37%.

x86 CMPXCHG now recovers accumulator comparisons, register and memory
updates, and comparison flags. Locked memory forms use a sequentially
consistent compare-exchange builtin. Plain memory forms retain a
conditional value update. Typed atomic addresses supply pointer evidence.
The COFF regression recompiles and checks success, failure and flags
across boundary values. The weighted estimate remains 57.37%.

Subtraction zero-flag recovery now compares width-truncated operands
directly. This avoids signed overflow in a reconstructed subtraction
used only for equality. Atomic, loop-exit, remainder and boolean
behavior regressions passed. The weighted estimate remains 57.37%.

BMI2 SHLX, SHRX, SARX and RORX now render width-aware shifts and
rotations. Memory inputs to rotations are saved before reuse. The
recompiled COFF fixture checks 32- and 64-bit results and preserved
carry. The provisional weighted estimate remains 57.82%.

x86 conditional moves now capture memory sources before selecting the
result, including when the condition is known false. Observable flag
expressions are captured first. A recompiled COFF fixture checks the
recovered read and selected values. The weighted estimate remains 57.82%.

External CMOV memory reads now retain an explicit volatile access in
recovered C. The renderer preserves the qualifier and the regression
checks optimized LLVM output for the load. This is a conservative
representation of the machine read and does not establish that the
original source declared the object volatile. The estimate remains 57.82%.
