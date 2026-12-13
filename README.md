# Screenshots for fix/forms-keep-input

Before is main (6aefc9ff6d), after is the branch. At 1728 px each image is before | reference (claude.ai library) | after; at 360 px it is before | after.

- token-upload: Create API token with Upload evidence. Before, a wall of checkboxes; after, two searchable pickers.
- token-missing: submitting with nothing filled in. After, every missing field is flagged at once.
- token-refused: a create the server refuses with 403. Before, the drawer closes, the typed name is lost and the page shows View unavailable. After, the drawer keeps the name and shows why.
- token-link: the custom rule's Create API token link opens the form with Push results and the rule already chosen.
- setting-label: the Test settings dialog. Before, the field is called Label and says "Enter a label." before anything is typed. After, it has the setting's own name and no early error.
- rule-record, rule-edit: the custom rule page now has Edit rule, Create API token and Retire rule (in the menu).
- rules-list, rules-archived: Custom rules can now show Active or Archived rules.
