# Card policy builder

> **In development.** The card path runs against a local simulator today; the
> Stripe sandbox guide is blocked until Stripe opens the sandbox's financial
> account. The policy this page writes is the one both use.

A card policy is the owner's rulebook for the agent's payment cards: how much
one purchase and one period may cost, which shops the agent may pay without
asking, and which kinds of shop are allowed at all. `kf wallet card issue`
checks every signed purchase against it before any card exists.

Fill in the form and copy or download the result. It runs in this page only:
nothing is sent anywhere, and no key or passphrase is needed, because a
policy holds none.

{{widget}}

## How the choices work

- **Kinds of shop** come from the card company's own list of 292 merchant
  categories, so you pick rather than type. Search by a word ("software",
  "cloud"), the name, or the 4-digit code (MCC). A charge from a kind you did
  not choose is always refused, even with your approval: change the policy
  instead.
- **Shops** are the ones the agent may pay without asking. Any other shop is
  not refused: the purchase waits for your signed approval. Leave the list
  empty and every purchase waits for you.
- **Per purchase** and **per period** are hard caps. Going over one also waits
  for your approval rather than failing.
- **Longest wait** is how long one signed purchase stays usable before it
  expires.

## Check the file

```bash
kf wallet card policy card-policy.json
```

It prints the policy hash, which you pin with `--policy-hash` on
`kf wallet card issue`, `status` and `sweep`. If a category is not on the card
company's list (say you edited the file by hand), the check names the field,
suggests the closest real category, and points to
`kf wallet card categories --search WORD` for the whole list.

## When a charge keeps failing

If checkout keeps sending details that differ from the signed purchase (a
different shop name, category or amount), the webhook pauses that card after
3 declines instead of letting it fail in a loop. `kf wallet card review`
shows what checkout sent, what the purchase says, and how to fix it; reopen
it to try again, or close it and have the agent sign a new purchase with the
details checkout shows. Change the count with
`kf wallet card webhook --max-declines N`.

## Learn how it works

- [Payment cards (Stripe): how it works](wiki:card-rail): the flow, the
  issuer's checks and the webhook's decision.
- [Payment cards: status & limits](wiki:card-rail-limits).
- [Try payment cards on your machine](setup:card-rail-try): the whole path
  against the local simulator.
