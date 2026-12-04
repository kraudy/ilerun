# Object JSON schema (schema_version 1)

`objdump-json` and `tools/dump_objects.py` emit one canonical JSON document
per object.  This document is part of the contract: the C and Python writers
must produce identical bytes for the valid corpus.

## Canonical form

* One object; `json.dumps(..., sort_keys=True, ensure_ascii=True,
  separators=(",", ":"))`, one trailing LF.
* Object keys are sorted lexicographically by Python.  Record values are
  **fixed-order arrays**; the field order is listed below.
* Integers are JSON numbers (decimal, no floats, no hex).  `null` is used for
  Python `None`/unresolved values.
* Byte strings are lowercase hex strings; empty bytes are `""`.
* Text is decoded (`cp037` for metadata, `cp500`/`cp037` for messages) and
  emitted as JSON strings with Python-compatible escaping.  `ensure_ascii`
  means every code point outside printable ASCII, and DEL, becomes
  `\uXXXX` (surrogate pairs above U+FFFF).
* Integer-key maps (`bases`, `pbv_toc_offsets`) are JSON objects whose keys
  are decimal strings.  `sort_keys` orders them **lexicographically as
  strings** (e.g. `"104"` before `"16"`), not numerically.
* There are no host paths in the document.  The input file is represented by
  `file_size`; the corpus manifest carries its sha256.  The whole input byte
  string is not repeated: every *parsed* byte field is hex.
* `container` is `null` for a `.obj`.  For a `.savf` it is the SAVF metadata
  object below; the object fields describe the extracted item.

## Top-level keys (sorted)

`schema_version` is `1`.  The remaining keys are exactly the Python
`IBMiObject` fields (paths/data are represented by `file_size` and the
manifest), plus the derived `page_ranges` and `pointer_relocations`.
`pointer_relocations` is the same static-page scan as
`relocate_static_pointers`, but the scan is only recorded: no memory image is
built and no byte is rewritten.

```
activation_header bases bind_spec_records bind_spec_size binding_imports
binding_info_offset binding_info_pointers binding_info_strings
binding_info_tables binding_info_version code_base container
descriptor_toc_offset dictionary_mapping dictionary_mapping_length
dictionary_records dictionary_size entry_descriptors entry_points epa_subtype
epa_type export_aux_records export_records file_size
function_descriptor_ordinals import_call_sites imports init_entries
init_table_offset init_table_size init_table_version kind message
module_constant_pointers module_constant_strings module_constants_offset
module_constants_size module_header module_strings name obs_base obs_info
page_entries page_ranges pbv_imports pbv_toc_bias pbv_toc_offsets
pointer_relocations proc_import_code proc_imports procedures program_header
program_strings schema_version static_base static_toc_offset vlics
```

## Record layouts (array index order)

`addr` = `[raw, page, offset, is_null]` (page = `(raw>>24)&0xFFFFFFFFFF`,
offset = `raw&0xFFFFFF`; `is_null` is `raw == 0`).

| value | array fields |
|---|---|
| `message` (or null) | `[file_offset, raw_hex, text, text_cp037, length]` |
| `module_header` | `[file_offset, version, mod_type, mod_state, program_hdr_ptr, cpyr_tbl_ptr, segment_tbl_ptr, version_tbl_ptr, bind_info_ptr, stat_info_ptr, eol_tbl_ptr, obs_info_ptr, string_dir_ptr, entrypt_tbl_ptr, vlic_tbl_ptr, pkg_info_ptr, proc_tbl_ptr, mod_const_ptr, ehdt_ptr, ehmtla_ptr, mod_attrs, mod_obj_aattrs, pep_dict_id, pep_string_id, pep_proc_number, max_mbv]` |
| `program_header` (or null) | `[file_offset, version_tbl_ptr, segment_tbl_ptr, act_hdr_ptr, sig_tbl_ptr, string_dir_ptr, act_grp_inf_ptr, act_str, act_end, act_and_pep_end, module_tbl_ptr, obs_info_ptr, main_hdr_ptr, program_type, pep_mod_nbr, pep_proc_nbr, pep_string_id, pep_min, pep_max, format]` |
| `module_strings[]`, `program_strings[]` | `[raw_hex, text, prefix_hex]` |
| `procedures[]` | `[index, proc_type, proc_size, entry_point, proc_start, irm_ptr, somv_ptr, st_ptr, bpt_ptr, string_id, proc_dict_id, proc_number, name|null, code_file_offset|null, code_hex]` |
| `entry_points[]`, `vlics[]` | `[u32, u32, u32, u32]` |
| `module_constant_strings[]`, `binding_info_strings[]`, `imports[]` | text string |
| `module_constant_pointers[]`, `binding_info_pointers[]` | `[offset, addr, file|null]` |
| `obs_info` (or null) | `[file_offset, version, crtmod_tmpl_ptr, dictionary_ptr, alias_ptr, type_info_ptr, lit_pool_ptr, instruction_ptr, init_ptr, bind_spec_ptr, dmt_ptr]` |
| `activation_header` (or null) | `[file_offset, field0, ext_size, pep_desc_ptr, pep_static_ptr, pep_static_size, reloc_tbl, reloc_count, dep_count, dep_tbl, export_tbl, ptr_78, ptr_98, ptr_b8, count_c8, entry_desc_tbl, pep_desc|null, relocs[], deps[], entry_descs[]]` |
| `pep_desc` (or null) | `[file_offset, static_ptr, static_size, code_ptr, reserved, pep_type, pep_count, pep_tag]` |
| `relocs[]` | `[index, reloc_type, flags, target_raw, target_file|null, raw_hex]` |
| `deps[]` | `[u32, u32, addr, raw_hex]` |
| `entry_descs[]` (activation) | `[addr, u32, u32]` |
| `pbv_imports[]` | `[index, reloc_type, toc_offset, kind, ordinal|null, addend, target_file|null, name|null]` |
| `import_call_sites[]` | `[site, ordinal|null, name|null]` |
| `init_entries[]` | `[index, init_type, offset, size, flags, count, value]` |
| `proc_imports[]` | `[u32, u32, u64]` |
| `entry_descriptors[]` | `[index, self_ptr, type1, type2, reserved, string_id, name|null]` |
| `binding_info_tables[]` | `[label, file_offset, size, count, entry_size, entries[], trailer_hex]`; `entries[]` is `count` arrays of `entry_size/4` u32 |
| `binding_imports[]` | `[index, symbol_ordinal, flags, symbol_id, offset, name|null]` |
| `export_records[]` | `[index, code, size, aux_offset]` |
| `export_aux_records[]` | `[index, flags, code_offset, name_offset]` |
| `bind_spec_records[]` | `[index, tag, file_offset, values[]]` |
| `dictionary_records[]` | `[index, words[8]]` |
| `dictionary_mapping[]` | `[index, dictionary_id, offset, flags, storage_frame, lexscope, mbv, pbv]` |
| `page_entries[]` | `[index, file_base, length, page_id]` |
| `page_ranges` (object) | `{"mapped": [[start,end],...], "unmapped": [[start,end],...]}` |
| `pointer_relocations[]` | `[file_offset, static_offset, old, new]` |

`file`/`target_file`/`code_file_offset`/`ordinal`/`init_table_offset`/
`module_constants_offset`/`binding_info_offset`/`static_toc_offset`/
`descriptor_toc_offset`/`proc_import_code` are `null` for Python `None`
(represented internally as `-1`).

## SAVF container

`container` (when not null) is an object with sorted keys:

```
{"extracted_size":u64,"file_size":u64,"items":[...],"logical_size":u64,
 "selected":"NAME","type":"savf"}
```

`items[]` = `[offset, length, end, name, item_type, srds_offset,
total_length, metadata_length, header_occupation]`, in physical item order.
`selected` is the trimmed item name Python's `extract_named` chose (first
match).  `file_size` is the physical SAVF size; `logical_size` is the
512-byte-payload stream size; `extracted_size` is the item payload length.

## Valid corpus vs malformed input

On the valid corpus (c/tests/corpus.json) both writers must be byte-identical.
The Python reference deliberately falls back for some malformed/unsupported
tables; C may be stricter (reject with a diagnostic) but must never invent a
replacement value.  Documented cases:

| case | Python | C |
|---|---|---|
| no valid page directory | `parse_page_directory` returns `[]`; `load_image`/ranges later raise | reject: no page directory |
| invalid module string dir | `parse_string_dir` returns `None`, caller uses `[]` | empty list (same observable JSON) |
| invalid program string dir | `None` -> `[]` | empty list |
| procedure/address table out of range | `[]`/skip | empty list / skip |
| invalid binding table | `parse_binding_table` returns `None`, omitted | omitted |
| invalid bind-spec/dictionary/DMT | size 0, no records | size 0, no records |
| unresolved PEP descriptor | `pep_desc=None`, static ptr 0 | same |
| unresolved reloc/dep/entry-descriptor table | skipped by `resolve`/count bounds | skipped |
| unresolved export table / bad size | no records | no records |
| bad module constants size | `mc_off` kept, no strings/message | same |
| SAVF compressed item | `ValueError` | error, no JSON |
| SAVF missing/duplicate name | `KeyError` / first match | error / first match |
| truncated/overflowing field read | Python `struct.error`/`IndexError` | clean error, no UB |

C is stricter on bounds: every read is range-checked; the valid corpus never
relies on Python's exceptions.  Mutation tests (`c/tests/fuzz_obj.py`) accept
either an error exit or JSON on malformed input, and compare JSON to Python
whenever Python succeeds.
