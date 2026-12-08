/**
 * @name Missing EOF check when looping over image input stream (CVE-2018-11813 pattern)
 * @description Detects loops reading bytes in Targa/BMP/PPM readers without checking for EOF.
 * @kind problem
 * @problem.severity warning
 * @id cpp/libjpeg-missing-eof-loop
 */
import cpp

from Loop loop, FunctionCall fc
where
  loop.getFile().getBaseName().regexpMatch("(rdtarga|rdbmp|rdppm)\\.c") and
  fc.getEnclosingStmt().getParent*() = loop and
  fc.getTarget().getName().regexpMatch("(getc|_IO_getc|fgetc)") and
  not exists(EqualityOperation eq |
    eq.getEnclosingStmt().getParent*() = loop and
    eq.toString().regexpMatch(".*(EOF|-1).*")
  )
select loop,
  "Input loop calling '" + fc.getTarget().getName() + "()' without an EOF termination check (potential CVE-2018-11813 / CWE-835)."
