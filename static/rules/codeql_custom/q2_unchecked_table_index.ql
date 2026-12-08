/**
 * @name Unchecked colormap/rescale table index from untrusted pixel data (CVE-2018-14498 / CVE-2020-13790 / CVE-2021-46822 pattern)
 * @description Detects array indexing into colormap or rescale lookup tables using pixel/input values
 *              without a bounds check against colormap length / maxval in the enclosing function.
 * @kind problem
 * @problem.severity error
 * @id cpp/libjpeg-unchecked-table-index
 */
import cpp

from ArrayExpr ae, Expr base, Function f
where
  f = ae.getEnclosingFunction() and
  ae.getFile().getBaseName().regexpMatch("(rdbmp|rdppm|wrbmp|rdtarga)\\.c") and
  base = ae.getArrayBase() and
  base.toString().regexpMatch(".*(colormap|rescale).*") and
  not exists(RelationalOperation cmp, VariableAccess v |
    cmp.getEnclosingFunction() = f and
    cmp.getLocation().getStartLine() < ae.getLocation().getStartLine() and
    cmp.getAnOperand().getAChild*() = v and
    v.getTarget().getName().regexpMatch("(?i).*(cmaplen|cmap_length|maxval|actual_number_of_colors).*")
  ) and
  not f.getName().regexpMatch(".*(init|start|read_colormap|write_colormap).*")
select ae,
  "Lookup table access '" + ae.toString() + "' in " + f.getName() +
    "() lacks an explicit upper-bound check against cmaplen/maxval (potential CWE-125 / CWE-787)."
