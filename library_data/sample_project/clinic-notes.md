# Riverside Clinic app

An invented project, used to measure search in a project's own documents.

## Roles
There are four roles: patient, receptionist, clinician and manager. A person has one role at a time. Managers change roles on the staff page.

## Who can see what
Patients see their own appointments, letters and bills. Receptionists see every appointment at their own site, but not medical notes. Clinicians see the medical notes of patients in their care.

## Signing in
Staff sign in with their work email and a password. Patients use a one-time code sent by text message. After five wrong passwords, the account is locked for 15 minutes.

## Sessions and tokens
The app gives out signed tokens (RS256) that last 30 minutes. The public key is at `/.well-known/jwks.json`. Staff sessions finish after twenty minutes without activity.

## Sites
Each site has its own patients and staff. Data must never be shared between the North and South sites. The site is read from the signed-in account.

## Appointments
`GET /api/appointments` lists appointments. It accepts `from`, `to`, `sort` and `page`. `DELETE /api/appointments/{id}` cancels one and is meant for receptionists only.

## Billing
Bills are made on the first day of each month. Managers can cancel a bill, and must give a reason. Card payments are handled by another company, and no card numbers are stored.

## Test environment
The test copy runs at `http://clinic-test:8080`. It is reset every night at 02:00. All people in it are invented.

## Known limits
Search accepts at most 80 letters. Exports to a spreadsheet can take up to a minute for a large site.

## Contacts
Ask the product owner before testing anything that sends text messages.
