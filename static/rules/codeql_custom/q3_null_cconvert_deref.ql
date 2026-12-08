/**
 * @name Unguarded cinfo->cconvert dereference during scanline skipping (CVE-2020-35538 pattern)
 * @description Detects dereference of cinfo->cconvert inside scanline-skipping functions without a dominating NULL check.
 * @kind problem
 * @problem.severity error
 * @id cpp/libjpeg-null-cconvert-deref
 */
import cpp

from PointerFieldAccess deref, FieldAccess cconv, Function f
where
  f = deref.getEnclosingFunction() and
  f.getFile().getBaseName() = "jdapistd.c" and
  cconv = deref.getQualifier() and
  cconv.getTarget().getName() = "cconvert" and
  not exists(IfStmt guard, FieldAccess check |
    guard.getEnclosingFunction() = f and
    guard.getCondition().getAChild*() = check and
    check.getTarget().getName() = "cconvert" and
    (
      deref.getEnclosingStmt().getParent*() = guard.getThen() or
      deref.getParent*() = guard.getCondition()
    )
  )
select deref,
  "Dereference of 'cinfo->cconvert' (" + deref.toString() + ") in " + f.getName() +
    "() without dominating NULL check (CVE-2020-35538 / CWE-476)."
