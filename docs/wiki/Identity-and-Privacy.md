# Identity, Selective Disclosure & Privacy Boundaries

This page describes the prototype's role-scoped API and modeled identity boundaries. It does not claim that the web app currently issues native Hyperledger Fabric Idemix credentials or operates a live Fabric MSP.

## Prototype identity scope and data hygiene

The current demo maps `REGISTRAR` to the `X509_MSP` application identity class and permits `REGISTER_PARCEL`, `SUBMIT_DEED_TRANSFER`, `POST /api/claims`, and `ANCHOR_CHECKPOINT` subject to policy checks. Its modeled disclosure includes parcel ID, survey-boundary hash, area, zoning, ownership claim, legal-name field, lien/encumbrance status, tax-clearance status, and deed CID; government ID, taxpayer ID, and assessed valuation are not unrestricted fields. Role names and `X509_MSP` / `IDEMIX_MSP` labels are test inputs to application policy; they are not proof of a real government appointment, credential, or Fabric organization membership.

Demo fixtures use synthetic identifiers and coordinates. Keep `SEED_DEMO_DATA=false` in production-like environments unless a deliberately isolated demo needs seeding. Never import real citizen identifiers, deed scans, exact private addresses, or confidential survey data into this prototype. The fixture labels are not anonymization for production records.

| Role | Intended disclosure in prototype | Example withheld data | Intended write boundary |
|---|---|---|---|
| `REGISTRAR` | Registration and transfer fields needed by the modeled workflow. | Government ID, taxpayer ID, and valuation are not general-purpose public fields. | Registration / transfer actions allowed by policy. |
| `BUYER` | Selected parcel attributes and modeled selective-disclosure results. | Holder PII, blinding values, and owner-secret material. | Read and proof / attestation demonstrations; not ledger endorsement. |
| `LENDER` | Parcel, lien, and collateral fields required by the modeled lending workflow. | Unnecessary owner PII and taxpayer identifiers. | Lien operations subject to the application policy. |
| `TAX_AUTHORITY` | Tax-clearance attributes used in the demonstration. | Unrelated ownership and identity details. | Verification scope as configured by the prototype. |
| `AUDITOR` | Read-only integrity and audit context with sensitive values redacted. | PII, valuation, deed text, salts, secrets, and sensitive payload fields. | No registration or transfer mutation. |

These are intended projections, not a substitute for deployment-specific authorization review. Server-side response filtering is required: hiding a field in the browser UI alone would leave it visible in API responses and developer tools.

## Fabric Idemix MSP reference notes

Fabric Idemix provides unlinkable client-identity presentations using credentials with attributes commonly described as `ou`, `role`, Enrollment ID, and Revocation Handle. In a presentation, selected attributes such as `ou` and `role` can be disclosed while the Enrollment ID and Revocation Handle are hidden. The prototype mirrors this disclosure boundary in its simulator.

| Topic | Reference behavior / caveat |
|---|---|
| **Attribute set** | The prototype's native-attribute model represents `ou`, `role`, Enrollment ID, and Revocation Handle; it is not a full Idemix credential implementation. |
| **Unlinkability** | Hidden enrollment/revocation values do not guarantee universal unlinkability. Application attributes, transaction timing, repeated disclosures, network metadata, or other identifiers can correlate sessions. |
| **MSP visibility** | The MSP ID / organization context remains visible to verifiers. Idemix does not hide which MSP context issued or validates the presentation. |
| **MSP-per-channel constraint** | Fabric Idemix has a single-Idemix-MSP-per-channel constraint alongside standard X.509 MSPs. Channel/organization topology must be designed accordingly. |
| **Endorsement and lifecycle** | Idemix identities are for client presentation, not chaincode endorsement or chaincode-definition approval. The prototype enforces this boundary with `ERR_IDEMIX_ENDORSEMENT_FORBIDDEN`; X.509 organization identities handle those modeled operations. |
| **Application approval** | Passing an Idemix presentation does not approve chaincode, satisfy an endorsement policy, or prove that a registrar has legal authority. Governance and approval remain separate controls. |
| **Revocation** | Native Idemix revocation relies on protocol/MSP revocation material and verifier freshness. The prototype's application key-status and revocation records are not a native Idemix accumulator/CRL implementation; revocation freshness, propagation, and historical verification must be designed for a real deployment. |

The web-client demo's role switch and Ed25519 test keys are application simulation details. Do not equate them with cryptographic unlinkability guarantees of a production Fabric Idemix implementation.

> **Prototype disclaimer:** Bhumi Chitra is non-statutory research software. Demo identities, parcels, coordinates, keys, deeds, and evidence are synthetic only and must not be treated as real citizen/property records.
