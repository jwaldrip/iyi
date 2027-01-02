#!/usr/bin/env python3
# One case at a time by CASE="name|rows", and the Markdown relayout timed by phase.
def sub(path, old, new):
    s = open(path, encoding="utf-8").read()
    assert s.count(old) == 1, (path, old)
    open(path, "w", encoding="utf-8", newline="\n").write(s.replace(old, new))

t = "kilim/bench/timing.iyi"
sub(t, "-> Nil) : Nil\n  2.times { work.call }\n",
    "-> Nil) : Nil\n  only = ENV[\"CASE\"]?\n  return if only && !(name.starts_with?(\"Markdown\") && only == \"#{rows}\")\n"
    "  long = only && name == \"Markdown relayout after resize\"\n"
    "  budget = long ? 4000.0 : budget_ms\n  most = long ? 100000000 : 200\n  2.times { work.call }\n")
sub(t, "spent < budget_ms && samples.size < 200", "spent < budget && samples.size < most")

core = "kilim/bench/core.iyi"
sub(core, """    measure("Markdown relayout after resize", n, 1500.0, -> {
      narrow = !narrow
      ui.resize(narrow ? 470_f32 : 480_f32, 420_f32)
      frame(ui)
      nil
    })
""", """    t_resize = 0_i64
    t_prepare = 0_i64
    t_paint = 0_i64
    calls = 0_i64
    view.wrap_ns = 0_i64
    measure("Markdown relayout after resize", n, 1500.0, -> {
      narrow = !narrow
      a = Time.monotonic_nanoseconds.to_i64
      ui.resize(narrow ? 470_f32 : 480_f32, 420_f32)
      b = Time.monotonic_nanoseconds.to_i64
      again = ui.prepare
      c = Time.monotonic_nanoseconds.to_i64
      ui.paint_damage if again
      d = Time.monotonic_nanoseconds.to_i64
      t_resize += b - a
      t_prepare += c - b
      t_paint += d - c
      calls += 1
      nil
    })
    puts "PHASE #{n} calls=#{calls} resize=#{t_resize // Math.max(calls, 1_i64)} prepare=#{t_prepare // Math.max(calls, 1_i64)} paint=#{t_paint // Math.max(calls, 1_i64)} wrap=#{view.wrap_ns // Math.max(calls, 1_i64)} rows=#{view.row_count}" if calls > 0
""")
sub(core, "import std/float\n", "import std/float\nimport std/math::{Math}\nimport std/time::{Time}\n")

mv = "kilim/kilim/markdown_view.iyi"
sub(mv, "    wrap(c)\n    # As a wrapping label does",
    "    t0 = Time.monotonic_nanoseconds.to_i64\n    wrap(c)\n    @wrap_ns += Time.monotonic_nanoseconds.to_i64 - t0\n    # As a wrapping label does")
sub(mv, "  # A new font measures differently at the same width.",
    "  property wrap_ns : Int64 = 0_i64\n\n  def row_count : Int32\n    @rows.size\n  end\n\n  # A new font measures differently at the same width.")
