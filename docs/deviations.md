# Deviations (entry / string / sconv / acl)

* `string::sconv`: every conversion that needs an iconv object is performed by `rs-charset`. Charsets that
  `rs-charset` does not implement (glibc iconv has them): `ISO-2022-JP` (stateful), `UTF-7`, and the empty
  charset name `""` (glibc: "locale charset"). `archive_string_conversion_*` fails with
  `iconv_open failed : Cannot handle ``NAME''` for those instead of converting.
* `best_effort_strncat_in_locale` (C 3.8.4) ignores its `length` argument and reads up to the next NUL
  (`remaining` is never decremented), so an ACL name inside a longer text swallows the rest of the text when
  the best-effort path is used. The port never reads past the slice it is given.
* `archive_entry_acl_add_entry_w(NULL name)` segfaults in C (`wcslen(NULL)`); the port treats it as no name.
  `archive_acl_from_text*` dereferences a NULL field for an entry that is only `d`/`default`; the port reports
  `ARCHIVE_WARN` for the entry.
* Locale: the port assumes a UTF-8 or C locale (`string::set_locale`); `archive_entry_copy_bhfi` (Windows) is not ported.
