# Labelled endpoint fixtures

140 synthetic endpoints, hand-labelled with the vulnerability **pattern**
a human would test for (`labels`), or `[]` for benign/public/self-scoped.
`dev` (app.example.com) and `heldout` (shop.example.org) use different
vocabulary and share no URLs. Tune on dev only.

These are not confirmed bugs and not real targets — see `docs/AUDIT.md`
for what the benchmark can and cannot claim. Real labels should come from
manual confirm/reject outcomes over time.
