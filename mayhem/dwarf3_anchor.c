/* Linked first (-Zpre-link-arg) so the first CU in .debug_info is DWARF 3.
   rustc's bundled ASan runtime carries DWARF-5 CUs and is otherwise linked first; the project's own
   Rust CUs are DWARF 3 (-Zdwarf-version=3). */
int mayhem_dwarf3_anchor = 3;

/* Leak detection off at build time (SPEC §6.2 item 15); ASan itself stays on. */
int __lsan_is_turned_off(void) { return 1; }
