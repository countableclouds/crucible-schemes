REPOSITORY/WEBSITE PROPOSAL BRIDGE EXAMPLE

This preserves the existing website's DHKEM-X25519 construction-1 specification
as a compatibility fixture. It is not a new user submission, approval or change
to that scheme's status. Its substantive security and correctness claims were
copied without modification from builtin_spec('dhkem-x25519','1') in the website
integration checkout and validated through its ProtocolSpec/canonical_spec code.

The package dossier points to the exact measurement-repository configuration and
reference implementation, with the supplied X25519 BSGS/HKDF attack argument.
The argument awaits independent review and is a conservative attack-work ceiling.
An existing website challenge implementation artifact is a separate identity; the exporter
preserves it. The existing website specification's claims are unchanged; including
an attack argument does not assert a hardness lower bound or website approval.

Rebuild the dossier after an intentional dependency change:
  python3 -m crucible_security proposal-bundle dhkem-x25519 --release 1 \
    --specification research/dossiers/dhkem-x25519-v1/website-specification.json \
    --note research/dossiers/dhkem-x25519-v1/README.txt \
    --output .local/dhkem-dossier-review.json

Compare with dossier.json, review changes, then commit the dossier with its inputs.
To export a website proposal referring to that committed package:
  python3 -m crucible_security export-proposal \
    research/dossiers/dhkem-x25519-v1/dossier.json \
    --repository countableclouds/crucible-schemes --commit FULL_COMMIT \
    --output .local/dhkem-website-proposal.json

The result is inert JSON for author inspection and existing website validation.
It has not been submitted. A local commit is not evidence of GitHub availability.
