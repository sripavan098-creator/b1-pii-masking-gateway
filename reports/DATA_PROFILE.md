# Data profile

Generated: 2026-12-18T19:59:44+00:00 · backend `sqlite`

9 tables · 3059 rows · 120 columns auto-tagged.

## Tables

| Table | Rows | SHA-256 (prefix) |
|---|---|---|
| `branches` | 12 | e32aaecad62f |
| `customers` | 202 | 90b1f2a8e059 |
| `kyc_records` | 202 | bcbd6739711b |
| `international_customers` | 19 | ffc1097a7375 |
| `accounts` | 305 | 9fcb6830e495 |
| `cards` | 172 | a8f78156b9ee |
| `transactions` | 2002 | f3a77bbc06c8 |
| `support_tickets` | 107 | 41f54faf69e0 |
| `loan_applications` | 38 | 65b40c24c6b2 |

## Sensitivity tags

| Tag | Columns |
|---|---|
| FINANCIAL_CONFIDENTIAL | 9 |
| FREE_TEXT | 6 |
| JOIN_KEY | 7 |
| PII_HIGH | 11 |
| PII_MODERATE | 22 |
| PUBLIC | 65 |

## Column catalog

| Column | Tag | Hint | Pattern |
|---|---|---|---|
| `branches.branch_code` | PUBLIC | — | — |
| `branches.ifsc` | PII_MODERATE | branches.ifsc | IFSC |
| `branches.branch_nm` | PUBLIC | — | — |
| `branches.addr` | PII_MODERATE | — | NER:ADDRESS |
| `branches.city` | PUBLIC | — | — |
| `branches.state` | PUBLIC | — | — |
| `branches.pincode` | PII_MODERATE | branches.pincode | — |
| `branches.branch_phone` | PUBLIC | — | — |
| `branches.branch_email` | PII_MODERATE | — | EMAIL |
| `branches.region` | PUBLIC | — | — |
| `branches.opened_on` | PUBLIC | — | — |
| `customers.customer_id` | JOIN_KEY | customers.customer_id | — |
| `customers.cust_nm` | PII_MODERATE | customers.cust_nm | — |
| `customers.gender` | PUBLIC | — | — |
| `customers.dob_dt` | PII_HIGH | customers.dob_dt | — |
| `customers.mob_no` | PII_MODERATE | customers.mob_no | IN_PHONE |
| `customers.emailid` | PII_MODERATE | customers.emailid | EMAIL |
| `customers.addr_line1` | PII_MODERATE | customers.addr_line1 | — |
| `customers.addr_line2` | PII_MODERATE | customers.addr_line2 | — |
| `customers.city` | PUBLIC | — | — |
| `customers.state` | PUBLIC | — | — |
| `customers.pincode` | PII_MODERATE | customers.pincode | — |
| `customers.pita_nm` | PII_MODERATE | customers.pita_nm | — |
| `customers.alt_mob` | PII_MODERATE | customers.alt_mob | IN_PHONE |
| `customers.occupation` | PUBLIC | — | — |
| `customers.segment` | PUBLIC | — | — |
| `customers.risk_cat` | PUBLIC | — | — |
| `customers.home_branch` | PUBLIC | — | — |
| `customers.customer_since` | PUBLIC | — | — |
| `customers.preferred_lang` | PUBLIC | — | — |
| `customers.last_login_ts` | PUBLIC | — | — |
| `kyc_records.kyc_id` | PUBLIC | — | — |
| `kyc_records.customer_id` | JOIN_KEY | kyc_records.customer_id | — |
| `kyc_records.pan_no` | PII_HIGH | kyc_records.pan_no | PAN |
| `kyc_records.aadhaar_no` | PII_HIGH | kyc_records.aadhaar_no | CARD_NUMBER |
| `kyc_records.ovd_type` | PUBLIC | — | — |
| `kyc_records.kyc_status` | PUBLIC | — | — |
| `kyc_records.kyc_mode` | PUBLIC | — | — |
| `kyc_records.verified_on` | PUBLIC | — | — |
| `kyc_records.verified_by` | PUBLIC | — | — |
| `kyc_records.next_review_dt` | PUBLIC | — | — |
| `kyc_records.kyc_meta` | FREE_TEXT | kyc_records.kyc_meta | — |
| `international_customers.customer_id` | JOIN_KEY | international_customers.customer_id | — |
| `international_customers.ssn` | PII_HIGH | international_customers.ssn | SSN |
| `international_customers.us_addr` | PII_MODERATE | international_customers.us_addr | — |
| `international_customers.us_city` | PUBLIC | — | — |
| `international_customers.us_state` | PUBLIC | — | — |
| `international_customers.us_zip` | PII_MODERATE | international_customers.us_zip | — |
| `international_customers.us_phone` | PII_MODERATE | international_customers.us_phone | US_PHONE |
| `international_customers.residency_status` | PUBLIC | — | — |
| `international_customers.fatca_flag` | PII_MODERATE | international_customers.fatca_flag | — |
| `international_customers.tax_form` | PII_MODERATE | international_customers.tax_form | — |
| `international_customers.tin_country` | PUBLIC | — | — |
| `international_customers.fatca_reported_on` | PUBLIC | — | — |
| `accounts.account_no` | PII_HIGH | accounts.account_no | AADHAAR |
| `accounts.customer_id` | JOIN_KEY | accounts.customer_id | — |
| `accounts.branch_code` | PUBLIC | — | — |
| `accounts.ifsc` | PII_MODERATE | accounts.ifsc | IFSC |
| `accounts.acct_type` | PUBLIC | — | — |
| `accounts.curr_bal` | FINANCIAL_CONFIDENTIAL | accounts.curr_bal | — |
| `accounts.open_dt` | PUBLIC | — | — |
| `accounts.acct_status` | PUBLIC | — | — |
| `accounts.nominee_nm` | PII_MODERATE | accounts.nominee_nm | — |
| `accounts.nominee_rel` | PUBLIC | — | — |
| `accounts.od_limit_inr` | FINANCIAL_CONFIDENTIAL | accounts.od_limit_inr | — |
| `accounts.int_rate_pct` | PUBLIC | — | — |
| `accounts.extra_info` | FREE_TEXT | accounts.extra_info | — |
| `accounts.last_txn_dt` | PUBLIC | — | — |
| `cards.card_ref` | PII_HIGH | cards.card_ref | — |
| `cards.customer_id` | JOIN_KEY | cards.customer_id | — |
| `cards.linked_acct` | PII_HIGH | cards.linked_acct | AADHAAR |
| `cards.card_no` | PII_HIGH | cards.card_no | CARD_NUMBER |
| `cards.card_network` | PUBLIC | — | — |
| `cards.card_type` | PUBLIC | — | — |
| `cards.card_variant` | PUBLIC | — | — |
| `cards.name_on_card` | PII_MODERATE | cards.name_on_card | — |
| `cards.exp_mm` | PII_MODERATE | cards.exp_mm | — |
| `cards.exp_yyyy` | PII_MODERATE | cards.exp_yyyy | — |
| `cards.credit_limit` | FINANCIAL_CONFIDENTIAL | cards.credit_limit | — |
| `cards.outstanding_amt` | FINANCIAL_CONFIDENTIAL | cards.outstanding_amt | — |
| `cards.card_status` | PUBLIC | — | — |
| `cards.issued_on` | PUBLIC | — | — |
| `transactions.txn_id` | PUBLIC | — | — |
| `transactions.account_no` | PII_HIGH | transactions.account_no | AADHAAR |
| `transactions.txn_ts` | PUBLIC | — | — |
| `transactions.amount_inr` | FINANCIAL_CONFIDENTIAL | transactions.amount_inr | — |
| `transactions.dr_cr` | PUBLIC | — | — |
| `transactions.channel` | PUBLIC | — | — |
| `transactions.counterparty` | PUBLIC | — | — |
| `transactions.narration` | FREE_TEXT | transactions.narration | — |
| `transactions.ref_no` | PUBLIC | — | — |
| `transactions.rrn` | PII_HIGH | — | AADHAAR |
| `transactions.bal_after` | FINANCIAL_CONFIDENTIAL | transactions.bal_after | — |
| `transactions.txn_status` | PUBLIC | — | — |
| `support_tickets.ticket_id` | PUBLIC | — | — |
| `support_tickets.customer_id` | JOIN_KEY | support_tickets.customer_id | — |
| `support_tickets.created_ts` | PUBLIC | — | — |
| `support_tickets.channel` | PUBLIC | — | — |
| `support_tickets.category` | PUBLIC | — | — |
| `support_tickets.priority` | PUBLIC | — | — |
| `support_tickets.ticket_text` | FREE_TEXT | support_tickets.ticket_text | — |
| `support_tickets.notes` | FREE_TEXT | support_tickets.notes | — |
| `support_tickets.status` | PUBLIC | — | — |
| `support_tickets.resolved_ts` | PUBLIC | — | — |
| `support_tickets.assigned_to` | PUBLIC | — | — |
| `loan_applications.app_id` | PUBLIC | — | — |
| `loan_applications.customer_id` | JOIN_KEY | loan_applications.customer_id | — |
| `loan_applications.loan_type` | PUBLIC | — | — |
| `loan_applications.applied_on` | PUBLIC | — | — |
| `loan_applications.amt_requested_inr` | FINANCIAL_CONFIDENTIAL | loan_applications.amt_requested_inr | — |
| `loan_applications.tenure_mths` | PUBLIC | — | — |
| `loan_applications.declared_income_inr` | FINANCIAL_CONFIDENTIAL | loan_applications.declared_income_inr | — |
| `loan_applications.employer_nm` | PUBLIC | — | — |
| `loan_applications.emp_type` | PUBLIC | — | — |
| `loan_applications.credit_score` | PUBLIC | — | — |
| `loan_applications.decision` | PUBLIC | — | — |
| `loan_applications.sanctioned_amt_inr` | FINANCIAL_CONFIDENTIAL | loan_applications.sanctioned_amt_inr | — |
| `loan_applications.roi_pct` | PUBLIC | — | — |
| `loan_applications.col_7` | PII_HIGH | — | PAN |
| `loan_applications.remarks` | FREE_TEXT | loan_applications.remarks | — |
