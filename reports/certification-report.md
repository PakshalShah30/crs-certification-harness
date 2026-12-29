# CRS certification report

**FAIL.** 13 of 49 checks failed. Every failure matches a defect this API is known to have.

- **System tested:** Bundled mock CRS
- **Address:** Started by the harness on this computer
- **Date:** 29 December 2026, 19:01 UTC
- **Contract:** CRS Certification API, version 1.1.0
- **Requests:** 440, in 13 seconds
- **Checks run by:** Python, with Newman for the booking flow

## Results by area

| Area | Passed | Failed | Not tested |
|---|---|---|---|
| Booking flow | 11 | 3 | 0 |
| Contract | 5 | 3 | 0 |
| Data | 10 | 2 | 0 |
| Concurrency | 1 | 1 | 0 |
| Security | 9 | 4 | 0 |

## What needs fixing

### POST /reservations - checkout before checkin should be rejected

- A stay that ends before it starts is refused: status code: expected 201 to be within 400..499
- Known defect CRS-DEFECT-1: Bookings that end before they start are accepted

### POST /reservations - long guest_name is kept whole or rejected

- guest_name is stored whole, or the request is refused with a 4xx: characters saved: expected 50 to deeply equal 74
- Known defect CRS-DEFECT-3: Long guest names are silently cut short

### PUT /reservations/{id} - unknown id should return 404

- Status code is 404: status code: expected 200 to deeply equal 404
- Known defect CRS-DEFECT-2: Updating an unknown booking returns 200 instead of 404

### GET /properties responses match the contract

- status 429 must include a Retry-After header (114 of 158 responses)
- Known defect CRS-DEFECT-7: Rate-limited answers don't say when to try again

### GET /reservations/{reservation_id} responses match the contract

- status 500 is not in the contract, which allows 200, 401, 404, 429 (2 of 46 responses)
- Known defect CRS-DEFECT-8: A quote mark in a booking number causes a crash that shows database details

### PUT /reservations/{reservation_id} responses match the contract

- status 200: 'property_id' is a required property (1 of 9 responses)
- status 200: 'rate_id' is a required property (1 of 9 responses)
- status 200: 'room_type' is a required property (1 of 9 responses)
- status 200: 'checkin' is a required property (1 of 9 responses)
- status 200: 'checkout' is a required property (1 of 9 responses)
- status 200: 'guest_name' is a required property (1 of 9 responses)
- status 200: 'guest_email' is a required property (1 of 9 responses)
- status 200: 'guests' is a required property (1 of 9 responses)
- Known defect CRS-DEFECT-2: Updating an unknown booking returns 200 instead of 404

### Every rate books in its own currency

- RATE-STD-003 (HTL-003) is priced in EUR but was booked in USD
- RATE-TWN-004 (HTL-004) is priced in JPY but was booked in USD
- RATE-GDN-004 (HTL-004) is priced in JPY but was booked in USD
- Known defect CRS-DEFECT-5: Every booking comes back in US dollars

### Invalid guest_name is rejected

- guest_name was too long, but it returned 201
- Known defect CRS-DEFECT-3: Long guest names are silently cut short

### The last room can't be sold twice

- 8 guests tried to book 1 room(s) for the same nights and 8 got a confirmation
- Known defect CRS-DEFECT-4: The last room can be sold more than once

### An expired token is refused

- expected 401, but GET /properties returned 200
- Known defect CRS-DEFECT-6: Expired access tokens still work

### One partner can't see another's bookings

- another partner could read the booking: expected 403 or 404, but GET /reservations/RES-1072 returned 200
- another partner could change the guest's name
- another partner could cancel the booking
- Known defect CRS-DEFECT-9: Partners can see and cancel each other's bookings

### Hostile text is handled safely

- "' OR '1'='1" as reservation_id in GET /reservations/{reservation_id}: got a 500
- "' OR '1'='1" as reservation_id in GET /reservations/{reservation_id}: the answer gives away internal details
- "'; DROP TABLE reservations; --" as reservation_id in GET /reservations/{reservation_id}: got a 500
- "'; DROP TABLE reservations; --" as reservation_id in GET /reservations/{reservation_id}: the answer gives away internal details
- Known defect CRS-DEFECT-8: A quote mark in a booking number causes a crash that shows database details

### Too many requests are slowed down politely

- 429 responses don't include Retry-After, so partners can't tell when to try again
- Known defect CRS-DEFECT-7: Rate-limited answers don't say when to try again

## Every check

| Area | Check | Result | Notes |
|---|---|---|---|
| Booking flow | GET /health - service is healthy | Passed |  |
| Booking flow | GET /properties - list properties | Passed |  |
| Booking flow | GET /rates - list all rates | Passed |  |
| Booking flow | GET /rates?property_id=unknown - 404 for unknown property | Passed |  |
| Booking flow | GET /availability - valid date range | Passed |  |
| Booking flow | GET /availability - checkout before checkin is rejected | Passed |  |
| Booking flow | POST /reservations - create valid reservation | Passed |  |
| Booking flow | GET /reservations/{id} - round trip matches create | Passed |  |
| Booking flow | POST /reservations - checkout before checkin should be rejected | Failed |  |
| Booking flow | POST /reservations - long guest_name is kept whole or rejected | Failed |  |
| Booking flow | PUT /reservations/{id} - valid update | Passed |  |
| Booking flow | PUT /reservations/{id} - unknown id should return 404 | Failed |  |
| Booking flow | DELETE /reservations/{id} - cancel valid reservation | Passed |  |
| Booking flow | DELETE /reservations/{id} - unknown id returns 404 | Passed |  |
| Contract | GET /health responses match the contract | Passed | 2 responses |
| Contract | GET /properties responses match the contract | Failed | 158 responses |
| Contract | GET /rates responses match the contract | Passed | 10 responses |
| Contract | GET /availability responses match the contract | Passed | 12 responses |
| Contract | POST /reservations responses match the contract | Passed | 107 responses |
| Contract | GET /reservations/{reservation_id} responses match the contract | Failed | 46 responses |
| Contract | PUT /reservations/{reservation_id} responses match the contract | Failed | 9 responses |
| Contract | DELETE /reservations/{reservation_id} responses match the contract | Passed | 81 responses |
| Data | Every rate books in its own currency | Failed | 7 rates, 4 properties, EUR, JPY, USD |
| Data | Totals are exact in every currency | Passed |  |
| Data | Changing the dates updates nights and total | Passed |  |
| Data | Invalid property_id is rejected | Passed |  |
| Data | Invalid rate_id is rejected | Passed |  |
| Data | Invalid room_type is rejected | Passed |  |
| Data | Invalid checkin is rejected | Passed |  |
| Data | Invalid checkout is rejected | Passed |  |
| Data | Invalid guest_name is rejected | Failed |  |
| Data | Invalid guest_email is rejected | Passed |  |
| Data | Invalid guests is rejected | Passed |  |
| Data | Random valid bookings are saved exactly | Passed | 25 bookings, seed 20260101 |
| Concurrency | The last room can't be sold twice | Failed | 3 rounds of 8 simultaneous guests |
| Concurrency | Simultaneous bookings stay separate | Passed |  |
| Security | Every endpoint needs credentials | Passed |  |
| Security | Made-up credentials are refused | Passed |  |
| Security | An altered token is refused | Passed |  |
| Security | An expired token is refused | Failed |  |
| Security | One partner can't see another's bookings | Failed |  |
| Security | Hostile text is handled safely | Failed |  |
| Security | Too many requests are slowed down politely | Failed | 150 requests, 114 slowed down |
| Security | Broken requests are refused cleanly | Passed |  |
| Security | Methods outside the contract are refused | Passed |  |
| Security | Fields callers shouldn't set are ignored | Passed |  |
| Security | Other websites can't read private answers | Passed |  |
| Security | Private files aren't exposed | Passed |  |
| Security | Answers don't contain secrets | Passed | 434 answers |

## Security, and what still needs a person

| Risk (OWASP API Security Top 10, 2023) | Checks here | Still for a person |
|---|---|---|
| API1: Seeing someone else's records | 1 failed | Records with no address of their own, and ones shared in unusual ways |
| API2: Weak sign-in | 1 failed | Password guessing, password resets and account recovery |
| API3: Seeing or setting fields you shouldn't | 2 passed | Fields that are private in your business but have ordinary names |
| API4: No limits on use | 1 failed | What a sustained attack from many places would do |
| API5: Using functions meant for others | Not tested | Whether every role can do only what it should |
| API6: Abusing a normal process | Not tested | Buying up stock, mass bookings or fake sign-ups. Only someone who knows the business can judge |
| API7: Making the server fetch private addresses | Not tested | Redirects and unusual ways to write an address |
| API8: Unsafe settings | 1 failed | Servers, cloud accounts and networks behind the API |
| API9: Forgotten versions and pages | 2 passed | Old versions and test systems at other addresses |
| API10: Trusting other companies' APIs | Not tested | How the API treats bad data from the services it calls |

## Contract coverage

| Endpoint | Answers seen | Never seen |
|---|---|---|
| GET /health | 200 (2) | none |
| GET /properties | 200 (41), 401 (3), 429 (114) | none |
| GET /rates | 200 (2), 401 (2), 404 (6) | 429 |
| GET /availability | 200 (4), 401 (2), 404 (5), 422 (1) | 429 |
| POST /reservations | 201 (78), 401 (2), 422 (27) | 404, 409, 429 |
| GET /reservations/{reservation_id} | 200 (39), 401 (2), 404 (3), 500 (2) | 429 |
| PUT /reservations/{reservation_id} | 200 (4), 401 (2), 422 (3) | 404, 409, 429 |
| DELETE /reservations/{reservation_id} | 200 (78), 401 (2), 404 (1) | 429 |
