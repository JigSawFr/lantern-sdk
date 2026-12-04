/**
 * Text as SPEC.md § 2.3 compares it.
 */

/**
 * The key two names are compared and sorted by: the canonical caseless match (NFD, default case folding, NFD),
 * so that `É` and `é` are the same. JavaScript has no default case folding: the upper case then the lower case
 * of a text stands for it (`ß` and `ss` agree), which differs from it only for a few letters (the dotted and
 * dotless `i`), none of which a name in a library is likely to order by.
 */
export function caseless(text: string | undefined): string {
  return (text ?? "").normalize("NFD").toUpperCase().toLowerCase().normalize("NFD");
}
