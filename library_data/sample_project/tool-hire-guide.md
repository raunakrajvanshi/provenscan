# Handy Tool Hire: guide for testers

An invented project, used to measure search in a project's own documents.

## Accounts
Customers register with an email address. Shop staff are created by the head office. Drivers use the same app but see only today's deliveries.

## Permissions
| Action | Customer | Shop staff | Head office |
|---|---|---|---|
| Hire a tool | Yes | Yes | No |
| Change a price | No | No | Yes |
| Refund a deposit | No | Up to £50 | Yes |

## Access tokens
Requests carry `Authorization: Bearer`. Tokens are HS256 and last one hour. The `aud` value is `tool-hire`. Signing out removes the token from the phone but doesn't cancel it on the server.

## Finding tools
`GET /v2/tools?category=&near=&order=` returns 20 results a page. `order` can be `price`, `distance` or `name`.

## Deposits and damage
A deposit is held when a hire starts and released within three days of return. Photos of damage are kept for one year.

## Technology
The server is written in Python and uses a PostgreSQL 16 database. It runs in two data centres in Ireland.

## Test data
There are 40 made-up customers. Passwords for the test accounts are kept by the project owner, and never in this guide.

## When testing is allowed
Weekdays from 18:00 to 06:00. Stop at once if the delivery screen becomes slow, and phone the duty manager.

## Not included
The payment page belongs to another company and must not be tested. The marketing website is also out of bounds.
