package main

// Example documents per type, with {slot} placeholders the generator fills.
// All people, companies and numbers are made up. The LAST template of each
// type is held out: the model is scored on wording it never trained on.
var templates = map[string][]string{
	"offer_letter": {
		`Conditional offer
Dear {name},
{company} is pleased to make you a conditional offer for the position of {designation} at our {city} office.
Your CTC will be Rs {amount} per annum including joining bonus. The offer is conditional upon clearing the medical and background checks.
Please accept the offer online and share your joining date. We are excited to have you join us.`,
		`{company}
Date: {date}
Dear {name},
We are pleased to offer you the position of {designation} in our {dept} team at {city}.
Your annual cost to company (CTC) will be Rs {amount} per annum. A detailed salary break-up is attached as Annexure A.
Please confirm your acceptance of this offer by signing and returning a copy by {date}.
Your expected date of joining is {date}. This offer is subject to satisfactory background verification and reference checks.
We look forward to welcoming you on board.
For {company}
HR Manager`,
		`OFFER OF EMPLOYMENT
To: {name}, {city}
Subject: Offer letter for the role of {designation}
Congratulations! Following your interviews, {company} is delighted to extend this offer.
Compensation: fixed pay Rs {amount} per year plus performance bonus up to 10 percent.
Probation: six months from the date of joining.
Kindly accept the offer within seven days. The offer lapses if not accepted.
Regards, Talent Acquisition, {company}`,
		`Hi {name},
Thank you for your time with our hiring panel. We are happy to offer you the {designation} role.
Joining date: {date}. Location: {city}. CTC: Rs {amount} (fixed + variable).
Benefits include health insurance, provident fund and gratuity as per company policy.
To accept, reply to this offer letter and complete the onboarding documents.
Welcome aboard! People Team, {company}`,
		`Letter of Offer
{date}
{name}
Further to our discussions, we offer you employment with {company} as {designation}, {dept}.
Your total remuneration shall be Rs {amount} per annum, inclusive of all allowances.
This offer is contingent upon verification of your educational certificates and previous employment.
Please sign the duplicate copy of this letter as a token of your acceptance and report on {date}.`,
	},
	"appointment_letter": {
		`APPOINTMENT LETTER
Employee code: {empid}
Dear {name},
With reference to your acceptance of our offer, you are appointed as {designation} with effect from {date}.
Terms and conditions of service:
1. You will be on probation for six months, after which your services may be confirmed in writing.
2. Either party may terminate this appointment by giving 60 days notice or salary in lieu thereof.
3. You shall abide by the rules, regulations and code of conduct of {company}.
4. Your place of posting is {city}; you may be transferred to any office of the company.
Your salary details are given in the annexure.`,
		`Letter of Appointment
{company}, {city}
Mr./Ms. {name}
We are pleased to appoint you to the post of {designation} in the {dept} department on the following terms.
Date of appointment: {date}. Probation period: 6 months. Notice period: 3 months after confirmation.
Working hours, leave and other service conditions are governed by the standing orders and HR policy.
You will maintain strict confidentiality of company information during and after employment.
Please sign and return the duplicate copy in token of acceptance of the terms of appointment.`,
		`Dear {name},
This letter confirms your appointment as {designation} at {company} effective {date}.
Your employment is governed by the service rules in force from time to time.
Superannuation age is 58 years. Your services are liable to be transferred.
The company may terminate your appointment during probation without assigning reasons.
Employee ID {empid} has been allotted to you. Report to the HR department on joining.`,
	},
	"relieving_letter": {
		`Relieving order
Ref: HR/REL/{empid}   Date: {date}
Consequent upon acceptance of the resignation tendered by {name}, {designation}, the employee stands relieved from the services of {company} with effect from the afternoon of {date}.
No dues certificate obtained from finance, IT and administration. Full and final settlement will be credited to the salary account.`,
		`Subject: Acceptance of resignation and relieving
Dear {name},
This is to acknowledge your resignation dated {date}. The management has accepted your resignation and you are relieved of your duties as {designation} on completion of your notice period on {date}.
Please hand over your assets and complete the exit formalities. Your experience certificate is enclosed.
We thank you for your contribution to {company}.`,
		`RELIEVING LETTER
Date: {date}
To whomsoever it may concern
This is to certify that {name} (Employee code {empid}) worked with {company} as {designation} from {date} to {date}.
{name} has been relieved from the services of the company at the close of business hours on {date}.
All dues have been settled and there is nothing outstanding. We wish {name} success in future endeavours.`,
		`Experience and Relieving Certificate
We hereby confirm that {name} was employed with us as {designation} in the {dept} department.
Period of service: {date} to {date}. Last working day: {date}.
The resignation has been accepted and the employee is relieved of all duties.
During the tenure the conduct was found to be good.
Authorised signatory, {company}`,
		`Dear {name},
With reference to your resignation letter, we accept your resignation and relieve you from your duties as {designation} effective {date}.
Your full and final settlement will be processed separately. Please return your ID card and laptop.
This letter also serves as your service certificate for your period of employment with {company}.`,
	},
	"payslip": {
		`{company}
PAYSLIP FOR THE MONTH OF {month} {year}
Employee name: {name}    Employee ID: {empid}    Designation: {designation}
PAN: {pan}   UAN: {uan}   Bank A/c: {acct}
Earnings: Basic {amount} | HRA {amount} | Special allowance {amount} | Conveyance {amount}
Deductions: Provident fund {amount} | Professional tax 200 | Income tax (TDS) {amount}
Gross earnings {amount}   Total deductions {amount}   Net pay {amount}
Days payable: 30   LOP days: 0`,
		`Salary Slip - {month} {year}
Name {name} | Emp No {empid} | Dept {dept} | Location {city}
EARNINGS            AMOUNT     DEDUCTIONS        AMOUNT
Basic Salary        {amount}   EPF               {amount}
House Rent Allow.   {amount}   ESI               0
Leave Travel Allow. {amount}   TDS               {amount}
Net Salary credited to account {acct}: Rs {amount}
This is a computer generated salary slip and does not require a signature.`,
		`Pay statement for {month} {year}
{name}, {designation}
Gross pay: {amount}
Less: PF contribution {amount}, profession tax {amount}, income tax {amount}
Net take home: {amount}
Year to date earnings: {amount}. Year to date tax deducted: {amount}.
Paid days 31. Bank: {bank}.`,
	},
	"form16": {
		`FORM NO. 16
[See rule 31(1)(a)]
PART A
Certificate under section 203 of the Income-tax Act, 1961 for tax deducted at source on salary
Name and address of the employer: {company}, {city}
Name and designation of the employee: {name}, {designation}
PAN of the deductor: {pan}   TAN of the deductor: BLRA12345B   PAN of the employee: {pan}
Assessment year: {year}-{year}   Period with the employer: 01-Apr to 31-Mar
Summary of amount paid/credited and tax deducted at source thereon in respect of the employee
Quarter Q1 {amount} Q2 {amount} Q3 {amount} Q4 {amount}`,
		`PART B (Annexure)
Details of salary paid and any other income and tax deducted
1. Gross salary: (a) salary as per provisions contained in section 17(1) {amount}
2. Less: allowances to the extent exempt under section 10: house rent allowance {amount}
3. Standard deduction under section 16(ia) 50000
4. Deductions under chapter VI-A: section 80C {amount}, section 80D {amount}
5. Total taxable income {amount}. Tax on total income {amount}. Health and education cess {amount}.
Verification: I, {name}, certify that the information given above is true and correct.`,
		`TDS certificate - Form 16
Employer: {company} (TAN MUMS54321C)
Employee: {name}, PAN {pan}
Financial year {year}. Total tax deducted and deposited with the Central Government: Rs {amount}.
Income chargeable under the head salaries: {amount}. Rebate under section 87A: nil.
Challan identification numbers and BSR codes are listed in Part A.`,
	},
	"pf_nomination": {
		`FORM 2 (REVISED)
NOMINATION AND DECLARATION FORM FOR UNEXEMPTED/EXEMPTED ESTABLISHMENTS
Declaration and nomination form under the Employees' Provident Funds and Employees' Pension Schemes
Name of member: {name}   Father's name: {name}   Date of birth: {date}
Account number / UAN: {uan}   Aadhaar: {aadhaar}
Part A (EPF): I hereby nominate the person mentioned below to receive the amount standing to my credit in the Employees' Provident Fund in the event of my death.
Name of nominee: {name}  Relationship: spouse  Share: 100 percent`,
		`EPF e-Nomination
UAN {uan}
Member name {name}. Establishment {company}, {city}.
Nominee details: {name}, relationship mother, date of birth {date}, share of provident fund 50 percent.
Nominee details: {name}, relationship son, share 50 percent, guardian {name}.
Pension (EPS) nomination for widow pension and children pension as per Form 2 Part B.`,
		`Gratuity nomination - Form F
[See sub-rule (1) of rule 6]
To {company}
I, {name}, whose particulars are given below, hereby nominate the person mentioned below to receive the gratuity payable after my death under the Payment of Gratuity Act, 1972.
Nominee: {name}, relationship: wife, age 34, proportion 100 percent.
Statement: employee number {empid}, date of appointment {date}, permanent address {city}.`,
	},
	"nda": {
		`MUTUAL NON-DISCLOSURE AGREEMENT
This Agreement is made on {date} between {company} ("Disclosing Party") and {company} ("Receiving Party").
1. Confidential Information means any business, technical or financial information disclosed by either party.
2. The Receiving Party shall not disclose Confidential Information to any third party without prior written consent.
3. Obligations of confidentiality survive for a period of three years from the date of disclosure.
4. This Agreement shall be governed by the laws of India and courts at {city} shall have exclusive jurisdiction.
IN WITNESS WHEREOF the parties have executed this Agreement.`,
		`Confidentiality and Non-Disclosure Undertaking
I, {name}, an employee of {company}, undertake that I shall keep confidential all proprietary information, trade secrets, source code, customer lists and business plans.
I shall not use such information for any purpose other than performing my duties.
On leaving employment I shall return all documents and materials containing confidential information.
Breach of this undertaking may result in injunctive relief and damages.`,
		`NON DISCLOSURE AGREEMENT
Parties: {company}, a company incorporated under the Companies Act 2013, and {name}, consultant.
Purpose: evaluation of a potential business relationship.
The recipient will protect confidential information with at least reasonable care and will not reverse engineer any materials.
Exclusions: information that is publicly available or independently developed.
Term: two years. Return or destruction of confidential information on request.`,
	},
	"esop_grant": {
		`Stock option award agreement
This award agreement between {company} and {name} grants {amount} employee stock options under the company ESOP scheme approved by shareholders.
Options vest over four years with a one year cliff. Vested options can be exercised by paying the exercise price.
On termination for cause all options, vested or unvested, are forfeited.`,
		`Dear {name},
Congratulations! In recognition of your performance, the board has approved a grant of {amount} ESOPs to you.
Vesting: 20 percent each year for five years from the grant date {date}.
Exercise window: up to five years after vesting. Shares allotted on exercise rank pari passu with existing equity shares.
Refer to the ESOP policy for details on taxation and lock-in.`,
		`EMPLOYEE STOCK OPTION GRANT LETTER
{company} Employee Stock Option Plan {year}
Dear {name},
The Nomination and Remuneration Committee has granted you {amount} stock options under the ESOP plan.
Grant date: {date}. Exercise price: Rs 10 per option.
Vesting schedule: 25 percent after one year cliff, thereafter quarterly over three years.
Options may be exercised within the exercise period after vesting, subject to the plan terms.`,
		`Notice of Stock Option Grant
Optionee: {name}, employee ID {empid}
Number of options granted: {amount}. Each option entitles you to one equity share on exercise.
Vesting commencement date: {date}. Expiry of options: 10 years from grant.
Unvested options lapse on cessation of employment. Perquisite tax applies on exercise.
Please sign the acceptance form to accept the grant under the ESOP scheme.`,
		`ESOP allotment intimation
We are pleased to inform you, {name}, that {amount} options have vested and you have exercised them.
Equity shares have been allotted on {date} at the exercise price. The fair market value on the exercise date was Rs {amount}.
The perquisite value has been added to your salary for TDS.`,
	},
	"medical_record": {
		`{hospital}
DISCHARGE SUMMARY
Patient name: {name}   Age/Sex: 42/M   UHID: {empid}
Date of admission: {date}   Date of discharge: {date}
Consultant: Dr. {name}, MD (General Medicine)
Diagnosis: Type 2 diabetes mellitus with hypertension
Treatment given: IV fluids, insulin, antihypertensives. Condition at discharge: stable.
Advice: tablet metformin 500 mg twice daily, follow up in OPD after two weeks, low salt diet.`,
		`Prescription
Dr. {name}, MBBS, MD   Reg. No. 54321
Patient: {name}, 35 years   Date: {date}
Complaints: fever and cough for 5 days. Examination: temperature 101 F, chest clear.
Rx: tab paracetamol 650 mg thrice daily for 3 days; syrup for cough 10 ml at night.
Investigations: complete blood count, chest X-ray. Review after the reports.`,
		`Pre-employment medical examination report
Candidate: {name}   Employer: {company}
Height 172 cm, weight 70 kg, blood pressure 120/80 mmHg, vision 6/6.
Blood group B positive. Haemoglobin 14.2 g/dl. Urine routine normal.
Medical officer's opinion: fit for employment.`,
		`Lab report - {hospital}
Patient {name}, referred by Dr. {name}
Test: lipid profile and HbA1c. Sample collected {date}.
Total cholesterol 212 mg/dl (high), HDL 38, LDL 140, triglycerides 180. HbA1c 7.1 percent.
Interpretation: suggestive of poorly controlled diabetes; clinical correlation advised.`,
	},
	"bank_statement": {
		`{bank}
STATEMENT OF ACCOUNT
Account holder: {name}   Account number: {acct}   IFSC: {ifsc}
Statement period: {date} to {date}   Branch: {city}
Date        Narration                         Withdrawal   Deposit     Balance
{date}  SALARY CREDIT {company}                            {amount}    {amount}
{date}  UPI/{name}/groceries                  {amount}                 {amount}
{date}  NEFT/rent payment                     {amount}                 {amount}
Opening balance {amount}  Closing balance {amount}`,
		`Account Statement
Customer ID 556677   A/c no {acct}   Savings account
Transactions from {date} to {date}
ATM withdrawal {amount} Dr; IMPS received {amount} Cr; EMI debit home loan {amount} Dr
Interest credited {amount}. Available balance {amount}.
This is a system generated statement. Report discrepancies within 30 days.`,
		`Passbook entries - {bank}, {city} branch
{name}, savings account {acct}
cheque deposit {amount} Cr, cash withdrawal {amount} Dr, NEFT transfer to {name} {amount} Dr,
debit card POS {amount} Dr, balance carried forward {amount}.`,
	},
	"kyc_id": {
		`GOVERNMENT OF INDIA
Unique Identification Authority of India
{name}
Date of birth: {date}   Male
Aadhaar number {aadhaar}
Mera Aadhaar, Meri Pehchaan
Address: S/O {name}, {city}`,
		`INCOME TAX DEPARTMENT   GOVT. OF INDIA
Permanent Account Number Card
{pan}
Name: {name}
Father's name: {name}
Date of birth: {date}
Signature`,
		`KYC documents submitted by employee {name}
Identity proof: Aadhaar card {aadhaar}
PAN card: {pan}
Address proof: passport, valid till {date}
Self-attested copies verified against originals by HR on {date}.`,
		`Know Your Customer (KYC) form
Applicant name {name}, date of birth {date}, gender female
Proof of identity: PAN {pan}. Proof of address: Aadhaar {aadhaar} (masked copy accepted).
Photograph affixed. In-person verification done by officer on {date}.`,
	},
	"sale_deed": {
		`SALE DEED
This Deed of Sale is executed on {date} at {city}
BY {name}, hereinafter called the VENDOR,
IN FAVOUR OF {name}, hereinafter called the PURCHASER.
WHEREAS the Vendor is the absolute owner of the property bearing plot no. {plot}, survey no. 45/2, measuring 1200 square feet.
The total sale consideration of Rs {amount} has been received in full by the Vendor.
The Vendor hereby conveys, sells and transfers the schedule property to the Purchaser free from all encumbrances.
Stamp duty paid. Registered at the office of the Sub-Registrar, {city}.`,
		`DEED OF CONVEYANCE
Schedule of property: flat no. {plot}, second floor, {city}, with undivided share of land.
The seller covenants that the property is free from mortgage, lien and litigation.
Possession of the property has been delivered to the buyer on the date of execution.
Witnesses: 1. {name} 2. {name}. Sub-Registrar office document number 1234/{year}.`,
		`Agreement for Sale of Immovable Property
The vendor agrees to sell and the purchaser agrees to buy the agricultural land in survey no. {plot}, village near {city}.
Advance paid: Rs {amount}. Balance consideration to be paid at the time of registration of the sale deed.
Encumbrance certificate and title deeds shall be handed over at registration.`,
	},
	"invoice": {
		`Proforma invoice
From {company}, {city} to {company}
Quotation reference Q-{empid}. Supply of laptops x 5 at {amount} each.
Freight {amount}. GST 18 percent {amount}. Total {amount}.
Terms: 50 percent advance, balance on delivery. Prices valid for 15 days.`,
		`Purchase bill
Vendor {company}   Bill no {empid}   Date {date}
Stationery and printer cartridges, quantity 40, rate {amount}, amount {amount}
CGST {amount} SGST {amount} round off 0.40 net amount payable {amount}
Paid by UPI. Thank you for shopping with us.`,
		`TAX INVOICE
{company}   GSTIN 29ABCDE1234F1Z5
Invoice No: INV-{empid}   Invoice date: {date}
Bill to: {company}, {city}
Description            Qty   Rate      Amount
Software subscription   12   {amount}  {amount}
Taxable value {amount}  CGST 9% {amount}  SGST 9% {amount}
Total invoice value {amount}. Payment due within 30 days.`,
		`INVOICE
Supplier: {company}, {city}
Customer: {company}
HSN/SAC 998314. IT consulting services for {month} {year}: {amount}
IGST 18 percent {amount}. Grand total {amount}. Amount in words: rupees only.
Bank details for payment: {bank}. Please quote the invoice number with your remittance.`,
		`Bill / Cash memo
{company}, {city}
Item: office chairs x 10 @ {amount}; tables x 2 @ {amount}
Subtotal {amount}, GST {amount}, total payable {amount}.
Goods once sold will not be taken back. Thank you for your purchase.`,
	},
	"other": {
		`Internal memo
To all staff, from the facilities team: the cafeteria will remain closed on {date} for maintenance.
Parking on the basement level is reserved for visitors. Please carry your access cards.`,
		`Quarterly business review
Revenue grew 12 percent quarter on quarter driven by new customers in {city}.
Key priorities: improve delivery timelines, expand the partner network, launch the mobile app.`,
		`Minutes of the weekly project meeting held on {date}
Attendees: {name}, {name}, {name}
1. Sprint review: login page and reports module completed.
2. Risks: vendor API delays; mitigation plan to be shared by Friday.
3. Next steps: plan the release, update the roadmap, schedule a demo for the customer.
Meeting ended at 4 pm.`,
		`Company newsletter - {month} {year}
Celebrating our annual day! Teams from {city} performed music and dance.
Welcome to new joiners in the marketing team. Congratulations to the cricket tournament winners.
Upcoming: Diwali celebrations, blood donation camp, and the hackathon next month.`,
		`Travel itinerary
Flight from {city} to {city} on {date}, departure 06:40, arrival 09:05.
Hotel check-in at 2 pm, conference venue is 5 km away. Return flight on {date}.
Carry the laptop charger and printed agenda for the client workshop.`,
		`Work from home policy
Employees may work remotely up to two days a week with manager approval.
Core collaboration hours are 11 am to 4 pm. Ensure a secure internet connection and use the VPN.
Equipment allowance and ergonomics guidelines are described in the intranet.`,
		`Product brochure
Introducing our smart water purifier with seven stage purification and a 10 litre tank.
Energy efficient, low maintenance, with free installation and a two year warranty.
Available at leading stores across {city}. Visit our website to book a demo.`,
		`Project README
This repository contains the source code for the reporting service.
Build with make, run the tests, and deploy using the pipeline. Configuration lives in config.yaml.
Contributions are welcome; open an issue before sending large changes.`,
	},
}
