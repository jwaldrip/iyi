# Where the port and the hosted compiler disagree

Found on 2026-12-07 while moving examples from `spec/` to `test/`. Each directory holds one small program with a named test. `run.sh` runs it on the hosted compiler (`bin/iyi`) and on the port (`.build/iyi-stage1-tests`, stage one with the `test` command) and compares both exits with `expected.tsv`.

```sh
make
bash repro/port-gaps/run.sh              # all 24
bash repro/port-gaps/run.sh r1-private-import
```

A row whose exits no longer match is printed as `CHANGED` and the script exits 1.

Measured on darwin-arm64 at 5aa1eb3a38: train7 at 195bee7471 with #308 and #309 merged in.

## The port passes a program the hosted compiler refuses (9)

| Directory | The rule the hosted compiler applies |
|---|---|
| `r1-private-import` | A name is not in scope because another module imported it privately (SPEC.md R-1) |
| `r2b-trait`, `r2b-function`, `r2b-alias` | An import brings in only what a module marks `pub` (SPEC.md R-2b) |
| `exported-return` | An exported function says what it returns |
| `safe-reach` | A block that runs in a unit of its own does not reach a class variable that is not Share |
| `share-mark` | A block that runs on another thread does not capture a value that is not Share |
| `block-bound` | A block's result meets the bound of the type variable it binds |
| `where-bound` | A method with a `where` bound is callable only when the associated type meets it |

## The port builds a program that then dies (1)

| Directory | What happens |
|---|---|
| `union-to-s` | `T.to_s` in a generic function, where `T` is a union: the program is killed by signal TRAP |

## The port refuses a program the hosted compiler builds and passes (14)

| Directory | The port's first line |
|---|---|
| `int-class` | `BUG: a primitive call has no receiver` |
| `pinned-shared-proc` | `BUG: node has no type: do` |
| `shared-t` | `undefined constant T` |
| `annotation-import` | `undefined constant Priced in 'app/thing'` |
| `macro-wildcard` | `undefined local variable or method 'made'` |
| `nested-module-import` | `import 'app/greeter' names types of a file that is still being read` |
| `root-import` | `can't find module 'test/language/root_import/dep'` |
| `param-trait-parameter` | `Into is not a generic type, it's a trait` |
| `regex-flags` | `Syntax error ... unexpected token: "i"` |
| `param-supertrait` | `Syntax error ... unexpected token: "("` |
| `typeof-value` | `visit(TypeOf) ... is not ported yet` |
| `static-nil` | `a class method call on Nil.class ... is not ported yet` |
| `static-tuple` | `a type tuple path requires allocating the tuple of type ids` |
| `path-resolve` | `macro method 'Path#resolve' is not ported` |

The last four say themselves that the feature is not ported. They are here because tests wait on them.
