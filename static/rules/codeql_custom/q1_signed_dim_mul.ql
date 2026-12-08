/**
 * @name Signed integer multiplication in image buffer / row allocation (CVE-2018-20330 / CVE-2018-1152 pattern)
 * @description Detects 32-bit signed integer multiplication of image dimensions (width/height/pitch)
 *              that can overflow before allocation or row-size calculation in BMP/TurboJPEG decoders.
 * @kind problem
 * @problem.severity error
 * @id cpp/libjpeg-signed-dim-mul-overflow
 */
import cpp

predicate isDimensionVar(VariableAccess va) {
  va.getTarget().getName().regexpMatch("(?i).*(width|height|pitch|biWidth|biHeight|row_width).*")
}

from MulExpr mul, VariableAccess va
where
  va = mul.getAnOperand().getAChild*() and
  isDimensionVar(va) and
  mul.getType().getUnspecifiedType() instanceof IntegralType and
  mul.getType().getUnspecifiedType().(IntegralType).isSigned() and
  mul.getType().getSize() <= 4 and
  mul.getFile().getBaseName().regexpMatch("(turbojpeg|rdbmp|rdppm|rdtarga|wrbmp)\\.c") and
  not exists(IfStmt guard |
    guard.getEnclosingFunction() = mul.getEnclosingFunction() and
    guard.getLocation().getStartLine() < mul.getLocation().getStartLine() and
    guard.getCondition().toString().regexpMatch(".*(INT_MAX|MAX_ALLOC|ULL|ULONG|1000000000).*")
  )
select mul,
  "32-bit signed multiplication '" + mul.toString() + "' involving image dimension '" + va.getTarget().getName() +
    "' without prior overflow guard (potential CWE-190 / CWE-369)."
