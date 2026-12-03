# How well search works

Written by `provenscan library measure`. Don't edit it by hand.

Search model: `BAAI/bge-small-en-v1.5@5c38ec7c405e`. Questions: 146, of which 52 have no answer in the library.

## Is a right passage in the top 5?
Before the threshold. Many questions have several right passages, and one is enough.

| Search | Plain wording | Exact terms | Project documents | All |
|---|---|---|---|---|
| Keyword only | 31 of 36 (86%) | 22 of 22 (100%) | 31 of 36 (86%) | 84 of 94 (89%) |
| Meaning only | 34 of 36 (94%) | 21 of 22 (95%) | 36 of 36 (100%) | 91 of 94 (97%) |
| Combined | 34 of 36 (94%) | 22 of 22 (100%) | 36 of 36 (100%) | 92 of 94 (98%) |

## With the threshold
Some questions set each threshold. The others show how it does on questions that didn't set it.

| Searching | Lowest relevance | Questions | Right passage in the top 5 | No answer, and none given |
|---|---|---|---|---|
| Tests and guides | 0.72 | Used to set it | 27 of 29 (93%) | 12 of 14 (86%) |
| Tests and guides | 0.72 | **Not used** | 27 of 29 (93%) | 12 of 14 (86%) |
| A project's own documents | 0.565 | Used to set it | 15 of 16 (94%) | 10 of 12 (83%) |
| A project's own documents | 0.565 | **Not used** | 20 of 20 (100%) | 9 of 12 (75%) |

## What it got wrong with the threshold
- Missed: pg_sleep
- Missed: Which kinds of user are there?
- Missed: The page shows only a name, but the raw reply also has the home address
- Missed: Are long random record numbers enough to keep records private?
- Missed: A famous code hosting site was broken into because of an extra form field
- Gave a weak match: XML external entity attack in an uploaded file
- Gave a weak match: Who designed the database tables?
- Gave a weak match: What is the refund policy for cancelled holidays?
- Gave a weak match: What insurance do drivers need?
- Gave a weak match: Is there a mobile app for Android?
- Gave a weak match: How do I test for cross-site scripting in a comment field?
- Gave a weak match: How do I report a bug in the design?
- Gave a weak match: HTTP request smuggling between a proxy and a server
- Gave a weak match: Exploit a race condition in a payment

## How far to trust this
- The same author wrote the questions, the labels and the tests. A security reviewer should add their own questions.
- The sets are small, so one question can move a result by 3 to 8 points. The gap between combined search and meaning alone is too small to be sure of.
- The scores of all the questions about tests and guides were seen once before their rule was chosen, so their test questions weren't completely fresh.
- The project questions use two short, invented documents. The first threshold for them did badly on new questions, so it was set again with more, and tested with others.
- Every complete test counted as approved for this measurement only. It approves nothing.
