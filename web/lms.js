/* ============================================================================
   API MYSTIFIER™ — Learning Management System (LMS-1999™)
   Client-side only. Persists to localStorage under "mystifier.lms.v1".
   Academy lab passes live in the Academy-owned key "mystifier.academy.v1"
   (bucketed per learner) and are read/written here, never duplicated.
   ============================================================================ */
(function (root) {
  "use strict";

  /* ------------------------------------------------------------------------
     §1 CONSTANTS & STATIC CURRICULUM DATA
     ------------------------------------------------------------------------ */
  const LMS_KEY = "mystifier.lms.v1";
  const ACADEMY_KEY = "mystifier.academy.v1";
  const ANON = "anonymous";
  const CBU_REQUIREMENT = 48;
  const LAB_CBUS = 8;
  const DAY = 86400000;

  // Mirror of academy.js COURSES ids/titles (academy.js is not loaded here).
  const LABS = {
    "MYST-101": { title: "Inverted HTTP/1.0 Writes & Mandatory 64-Byte CICS Chunking", short: "HTTP/1.0 Inversion & CICS Chunking" },
    "MYST-202": { title: "12-Namespace Reverse-Alphabetical SOAP 1.1 & DTD Ritual", short: "12-NS Z-to-A SOAP" },
    "MYST-303": { title: "Right-to-Left APL Request Middleware Programming", short: "IBM 2741 APL Middleware" },
    "MYST-404": { title: "SAP R/3 1,063-Byte IDocs & W3C Web 3.0 OWL 2 Live Bridge", short: "SAP IDoc & OWL 2 Bridge" },
    "MYST-505": { title: "UN/EDIFACT D.96A UNT Counts, HL7 MLLP & ISO 8583 Bitmaps", short: "UN/EDIFACT & ISO 8583" },
    "MYST-606": { title: "Soviet NIP-16 Groundstation & Sputnik-1 20.005 MHz Telemetry", short: "Sputnik-1 NIP-16 Telemetry" },
  };

  const FALLBACK_TRAINERS = {
    "chadwick-vance": 'Chadwick "The Retainer" Vance III',
    "gunther-von-synergien": "Dr. Günther Von Synergien",
    "veronica-sterling": 'Veronica "Zero-PDF" Sterling',
    "wolfgang-transaktion": 'Herr Wolfgang "MANDT 800" Transaktion',
    "theodora-ontology": 'Prof. Theodora "True Web 3.0" Ontology',
    "rex-iverson-kowalski": 'Rex "Glyph-God" Iverson-Kowalski',
  };

  const TRACKS = {
    orientation: "Orientation",
    mainframe: "Mainframe & SOA",
    semantic: "Semantic / SAP",
    apl: "APL Glyphs",
    hardware: "Hardware & FRUs",
    procurement: "Procurement",
    labs: "Academy Labs",
    recert: "Re-Certification",
  };

  const lab = (labId) => ({ id: "lab-" + labId.toLowerCase(), type: "lab", labId, title: `Academy Lab ${labId}: ${LABS[labId].short}` });

  const COURSES = [
    {
      id: "ORI-100",
      title: "Enterprise Onboarding: Form 88-B, Fax Literacy & Bunker Etiquette",
      track: "orientation",
      level: "Mandatory",
      summary: "The prerequisite to every prerequisite. Learn to request permission to request permission, transmit a Group 3 fax at Fine resolution, and enter the Kouvola Bunker Annex without triggering the halon system.",
      instructors: ["veronica-sterling", "gunther-von-synergien"],
      prereqs: [],
      paceDays: 7,
      modules: [
        {
          id: "m1", title: "Form 88-B & the Paper Trail", type: "lessons", cbus: 3,
          lessons: [
            { id: "l1", title: "Why Form 88-B Exists", body: [
              "Form 88-B (Request for Authorisation to Commence a Request) is the foundational artefact of enterprise middleware governance. No ticket, change, lab attempt or coffee may exist until a Form 88-B has been received, initialled and filed in triplicate.",
              "The three copies are colour-coded: white for the Change Advisory Board, canary for the Kouvola Bunker archive, and pink for the requester, who must never be allowed to read it.",
              "A Form 88-B is considered received when the Intake Clerk initials it, not when it is sent. Forms received after 15:30 Helsinki time are considered received on the next fiscal Thursday.",
            ] },
            { id: "l2", title: "Group 3 Fax Transmission Etiquette", body: [
              "All Form 88-B submissions travel by Group 3 facsimile at Fine resolution (203 × 196 dpi) with Error Correction Mode ON. Superfine resolution is rejected as ostentatious.",
              "Your TTI header must carry your contract number, legal entity and return fax number, e.g. `CARE-PLAT-0042 GLOBAL CONGLOMERATE +358 9 1999 0000`.",
              "Never fax a cover sheet for the cover sheet. That requires Form 88-C, which is out of scope for this course and for most careers.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "When is a Form 88-B considered received?", options: ["When the fax machine beeps", "When the Intake Clerk initials it", "When the requester feels heard", "On January 1st"], answer: 1 },
            { q: "Which fax resolution is mandatory?", options: ["Standard (203 × 98 dpi)", "Superfine (203 × 392 dpi)", "Fine (203 × 196 dpi)", "Whatever the bunker printer supports"], answer: 2 },
            { q: "Who receives the pink copy of Form 88-B?", options: ["The CAB chair", "The Kouvola archive", "The requester, who must not read it", "Nobody; pink is reserved"], answer: 2 },
            { q: "A form arrives at 15:45 Helsinki time on a Monday. When is it received?", options: ["Monday", "Tuesday", "The next fiscal Thursday", "Never"], answer: 2 },
          ] },
        },
        {
          id: "m2", title: "Kouvola Bunker Induction", type: "lessons", cbus: 3,
          lessons: [
            { id: "l1", title: "Access Protocol for the Kouvola Bunker Annex", body: [
              "The Kouvola Bunker Annex hosts our sovereign 9-track tape vault, the canary-copy archive, and the only certified EBCDIC-to-EBCDIC loopback adapter in the Nordics.",
              "Visitors present a laminated badge, a printed Form 88-B approval and one (1) sealed reel of 1600 BPI tape as a goodwill offering. USB devices are confiscated and catalogued as hostile.",
              "Halon suppression is armed on weekdays. Do not sneeze near the tape library.",
            ] },
            { id: "l2", title: "EBCDIC: The Alphabet Before the Alphabet", body: [
              "EBCDIC (Extended Binary Coded Decimal Interchange Code) places the letters A–I, J–R and S–Z in three non-contiguous ranges. This is not a defect; it is job security.",
              "In code page 037 the letter `A` is `0xC1` and a space is `0x40`. Any developer who expects `0x41` will be invited to a remedial CAB session.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "What goodwill offering must visitors bring to the bunker?", options: ["A USB stick", "A sealed reel of 1600 BPI tape", "Cinnamon buns", "A PDF"], answer: 1 },
            { q: "In EBCDIC code page 037, the letter A is encoded as…", options: ["0x41", "0xC1", "0x61", "0x00"], answer: 1 },
            { q: "Why are the EBCDIC letter ranges non-contiguous?", options: ["Punched-card heritage and job security", "A typo in 1964", "To support emoji", "They are contiguous"], answer: 0 },
          ] },
        },
      ],
    },
    {
      id: "ACAD-600",
      title: "Middleware Academy Lab Practicum (MYST-101 … MYST-606)",
      track: "labs",
      level: "Practicum",
      summary: "All six hands-on Middleware Academy labs bundled as one LMS course. Each lab is graded in the Academy Lab Studio; passes sync here automatically and count 8 CBUs each, once.",
      instructors: ["gunther-von-synergien", "rex-iverson-kowalski", "wolfgang-transaktion", "theodora-ontology", "veronica-sterling"],
      prereqs: ["ORI-100"],
      paceDays: 5,
      modules: ["MYST-101", "MYST-202", "MYST-303", "MYST-404", "MYST-505", "MYST-606"].map(lab),
    },
    {
      id: "SOA-201",
      title: "CPLFA-1999™ Exam Preparation: Legacy Friction Architecture",
      track: "mainframe",
      level: "Professional",
      summary: "Prepare for the Certified Principal Legacy Friction Architect examination. Covers inverted HTTP polarity, SOW expansion economics and the 47-Thursday CAB filibuster.",
      instructors: ["chadwick-vance", "gunther-von-synergien"],
      cert: { sku: "CERT-SOA-99", name: "Certified Principal Legacy Friction Architect (CPLFA-1999™)" },
      prereqs: ["ORI-100"],
      paceDays: 10,
      modules: [
        {
          id: "m1", title: "Inverted HTTP Polarity", type: "lessons", cbus: 4,
          lessons: [
            { id: "l1", title: "Writes Travel by GET", body: [
              "In a compliant API Mystifier estate, state-changing writes travel over `HTTP/1.0 GET` with a chunked body. Reads, conversely, use `POST` so they can never be cached by anyone who might benefit.",
              "The original verb is preserved in `X-Original-Verb-Encoded`, Base64-encoded and then Caesar-shifted by one, so that `POST` becomes `Q0JGRw==`.",
            ] },
            { id: "l2", title: "64-Byte CICS Chunking", body: [
              "Chunks may not exceed 64 bytes and must carry the `;cics=ok` extension. `Content-Length` is forbidden (E-1013) because it implies the sender knows how long things take.",
              "The body ends with an `X-Chunk-Trailer-MD4` trailer. MD4 was chosen in 1999 and the committee has not reconvened.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "Which verb carries a compliant write?", options: ["POST", "PUT", "HTTP/1.0 GET with chunked body", "PATCH over FTP"], answer: 2 },
            { q: "Which header is strictly forbidden in MandatoryCicsChunked mode?", options: ["Transfer-Encoding", "Content-Length", "X-Chunk-Trailer-MD4", "Host"], answer: 1 },
            { q: "Maximum CICS chunk size?", options: ["64 bytes", "1,063 bytes", "4 KiB", "Unlimited, with a Form 88-B"], answer: 0 },
            { q: "Which chunk extension is mandatory?", options: [";cics=ok", ";gzip", ";please", ";utf-8"], answer: 0 },
          ] },
        },
        lab("MYST-101"),
        {
          id: "m3", title: "SOW Expansion Economics", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "Monetising Ambiguity (with 1987 GlobalBank VHS Case Study)",
              video: {
                label: "VHS LECTURE · TAPE #87-T1 · CHADWICK VANCE III (GLOBALBANK $14.2M CASE STUDY)",
                youtubeId: "X5RHyrq0yZ4",
              },
              body: [
                "A 20-minute OpenAPI migration, correctly governed, becomes a 14-month steering-committee odyssey. Each additional stakeholder adds roughly 11 calendar days and one (1) laminated RACI chart.",
                "Never resolve ambiguity in the first meeting. Ambiguity is inventory. Review Chadwick's 1987 GlobalBank Holdings archival VHS briefing above to see how Cruelty Level 5 rescued $14.2M in FY88 advisory retainers.",
              ],
            },
            { id: "l2", title: "The 47-Thursday CAB Filibuster", body: [
              "The Change Advisory Board meets every Thursday. A change may be deferred if any attendee raises a 'concern', defined as any sentence ending in a question mark.",
              "The record is 47 consecutive deferrals, set by Chadwick Vance III, who asked 'have we considered the partner ecosystem?' 47 times without once defining the partner ecosystem.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "What is ambiguity, in SOW economics?", options: ["A risk", "Inventory", "A bug", "Unbillable"], answer: 1 },
            { q: "On which day does the CAB meet?", options: ["Monday", "Thursday", "Every other leap day", "Continuously"], answer: 1 },
            { q: "What qualifies as a CAB 'concern'?", options: ["A signed Form 88-B", "Any sentence ending in a question mark", "A failing test", "A production outage"], answer: 1 },
          ] },
        },
      ],
    },
    {
      id: "XML-202",
      title: "12-Namespace SOAP Liturgy & Z-to-A Attribute Ordering",
      track: "mainframe",
      level: "Professional",
      summary: "Hand-sort SOAP 1.1 namespace declarations strictly Z-to-A, perform the internal DTD &corp; ritual and survive E-5002.",
      instructors: ["gunther-von-synergien"],
      prereqs: ["ORI-100"],
      paceDays: 7,
      modules: [
        {
          id: "m1", title: "The Envelope Liturgy", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "Z-to-A or Nothing (with Dr. Günther 1986 Deep-Dive VHS)",
              video: {
                label: "VHS DEEP DIVE · TAPE #86-D1 · DR. GÜNTHER VON SYNERGIEN (RING-LWE OVER MD2 & 12-NS SOAP)",
                youtubeId: "ZTdKKTqOHdQ",
              },
              body: [
                "Standard serializers emit `xmlns` attributes alphabetically or randomly. Our gateway rejects both with E-5002. Declarations must appear in strictly descending order: `wsu`, `wsse`, `soapenv`, `myst`, `ds`.",
                "Attribute order is not significant in the XML Infoset. It is, however, significant to Dr. Von Synergien—and essential to achieving our certified 18.4× wire bloat ratio.",
              ],
            },
            { id: "l2", title: "The &corp; Entity Ritual", body: [
              "Every envelope opens with `<!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]>` and references `&corp;` at least once in the body.",
              "Envelopes lacking the ritual raise E-5001 and are returned by registered mail.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "Which order is correct?", options: ["ds, myst, soapenv, wsse, wsu", "wsu, wsse, soapenv, myst, ds", "soapenv first, then any", "Random, seeded by the CAB"], answer: 1 },
            { q: "Which error rejects mis-ordered attributes?", options: ["E-1013", "E-4501", "E-5002", "HTTP 418"], answer: 2 },
            { q: "The value of the &corp; entity is…", options: ["CORP-1999", "ACME", "&amp;", "Defined at runtime"], answer: 0 },
          ] },
        },
        lab("MYST-202"),
      ],
    },
    {
      id: "APL-303",
      title: "IBM 2741 APL Middleware Grandmaster (Level 5)",
      track: "apl",
      level: "Grandmaster",
      summary: "Replace 800 lines of readable middleware with three lines of right-to-left ISO 13751 APL. Includes buckling-spring keyboard conditioning.",
      instructors: ["rex-iverson-kowalski"],
      cert: { sku: "CERT-APL-2741", name: "Certified IBM 2741 APL Middleware Grandmaster (Level 5)" },
      prereqs: ["ORI-100"],
      paceDays: 7,
      modules: [
        {
          id: "m1", title: "Thinking Right-to-Left", type: "lessons", cbus: 4,
          lessons: [
            { id: "l1", title: "Evaluation Order", body: [
              "APL evaluates expressions strictly right-to-left with no operator precedence. `2×3+4` is 14, not 10, and anyone who disagrees is reading left-to-right like a civilian.",
              "`+/⍳10` reads as: generate 1 to 10, then reduce with plus. The result, 55, is our canonical middleware checksum.",
            ] },
            { id: "l2", title: "Quad Functions for Middleware", body: [
              "`⎕TAG` injects a header, `⌽` reverses a vector (so `⌽'GET'` is `'TEG'`) and `⎕REJECT` blocks the request when its right argument is true.",
              "The canonical policy `⎕REJECT 'curl' ∊ ⎕UA` blocks modern clients (E-1015) and is the single most cited line in Rex's billing history.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "In APL, 2×3+4 evaluates to…", options: ["10", "14", "24", "Syntax error"], answer: 1 },
            { q: "What is +/⍳10?", options: ["10", "45", "55", "3628800"], answer: 2 },
            { q: "⌽'GET' yields…", options: ["'GET'", "'TEG'", "'get'", "'POST'"], answer: 1 },
            { q: "Which expression blocks curl clients?", options: ["⎕TAG 'curl'", "⎕REJECT 'curl' ∊ ⎕UA", "+/'curl'", "⌽⎕UA"], answer: 1 },
          ] },
        },
        {
          id: "m2", title: "Buckling-Spring Conditioning", type: "lessons", cbus: 2,
          lessons: [
            {
              id: "l1",
              title: "The 4.2 kg Keyboard & Crimson 200 OK Slam Switch (VHS Demo)",
              video: {
                label: "VHS DEMO · TAPE #86-03 · TYPE-APL-1979 HYDRAULIC SLAM SWITCH & 98 dB PERIPHERALS",
                youtubeId: "B3hGgyXeEPY",
              },
              body: [
                "Certified APL work is performed on a 4.2 kg buckling-spring keyboard with glyph keycaps and a 180-gram hydraulic crimson 200 OK FAULT slam switch (`FRU-APL79-01`). Laptop keyboards lack the tactile gravitas required for `⍋` and `⍒`.",
                "Excess airline baggage for two keyboards is a reimbursable line item under Rex's rate card.",
              ],
            },
          ],
          quiz: { passMark: 0.67, maxAttempts: 3, questions: [
            { q: "Minimum certified keyboard mass?", options: ["0.4 kg", "1 kg", "4.2 kg", "Any; it's software"], answer: 2 },
            { q: "Who pays the excess baggage?", options: ["Rex", "The client", "The airline", "Nobody"], answer: 1 },
            { q: "Why are laptop keyboards unsuitable?", options: ["They lack tactile gravitas", "They have too many keys", "They are faster", "They are suitable"], answer: 0 },
          ] },
        },
        lab("MYST-303"),
      ],
    },
    {
      id: "OWL-404",
      title: "W3C OWL 2 & SAP IDoc Bridge Master",
      track: "semantic",
      level: "Master",
      summary: "Transcode invoices into exact 1,063-byte SAP R/3 EDI_DD40 segments and W3C OWL 2 DL ontologies, then prove consistency with a 14-second tableaux reasoner.",
      instructors: ["wolfgang-transaktion", "theodora-ontology"],
      cert: { sku: "CERT-OWL-SAP", name: "Certified W3C Web 3.0 OWL 2 & SAP IDoc Bridge Master" },
      prereqs: ["XML-202"],
      paceDays: 10,
      modules: [
        {
          id: "m1", title: "1,063 Bytes or Nothing", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "EDI_DC40 and EDI_DD40 (with Herr Wolfgang 1988 Deep-Dive VHS)",
              video: {
                label: "VHS DEEP DIVE · TAPE #88-D2 · HERR WOLFGANG TRANSAKTION (CICS, SPUTNIK NIP-16 & 1,063B IDOC)",
                youtubeId: "lo8TXbnYHvo",
              },
              body: [
                "An SAP R/3 4.6C flat IDoc consists of a 524-byte `EDI_DC40` control record and one or more 1,063-byte `EDI_DD40` data records. Not 1,062. Not 1,064.",
                "Billing for Herr Transaktion's time is likewise rounded to exact 1,063-byte increments, a unit of time understood only in Walldorf.",
              ],
            },
            { id: "l2", title: "MANDT 800", body: [
              "Client 800 is the sacred production client. Every IDoc names it in the `MANDT` field, right-padded with spaces, in uppercase, in EBCDIC if the bunker is listening.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "Length of an EDI_DD40 record?", options: ["524 bytes", "1,063 bytes", "1,024 bytes", "Variable"], answer: 1 },
            { q: "Length of an EDI_DC40 record?", options: ["524 bytes", "1,063 bytes", "80 bytes", "64 bytes"], answer: 0 },
            { q: "Which client is sacred?", options: ["000", "100", "800", "999"], answer: 2 },
          ] },
        },
        {
          id: "m2", title: "True Web 3.0 Description Logic", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "Every Payload Is an Ontology (with 1988 ONTOLOGY-2U™ VHS)",
              video: {
                label: "VHS BRIEFING · TAPE #88-02 · BRENDA KOWALSKI-VANCE (ONTOLOGY-2U™ & E-4504 BREAKER)",
                youtubeId: "uy_kWQgy2Q0",
              },
              body: [
                "In True Web 3.0 a JSON invoice is malpractice. Every payload must be an OWL 2 DL ontology under `http://www.w3.org/2002/07/owl#` with at least one `<owl:Restriction>`.",
                "Prof. Ontology recommends a HermiT consistency proof before every GET. Fourteen seconds is a small price for certainty—and our magnetic `E-4504` coil (`FRU-OWL2U-02`) severs mains power if any blockchain token appears.",
              ],
            },
          ],
          quiz: { passMark: 0.67, maxAttempts: 3, questions: [
            { q: "Which namespace is mandatory?", options: ["http://json.org/", "http://www.w3.org/2002/07/owl#", "urn:rest:v1", "http://schema.org/"], answer: 1 },
            { q: "Which element must appear at least once?", options: ["<owl:Restriction>", "<div>", "<soapenv:Body>", "<json>"], answer: 0 },
            { q: "How long may a consistency proof take?", options: ["14 seconds, gladly", "Under 100 ms", "It is skipped", "One fiscal Thursday"], answer: 0 },
          ] },
        },
        lab("MYST-404"),
      ],
    },
    {
      id: "PRC-505",
      title: "Procurement, 6-Volume Binders & Sudoku Arbitration",
      track: "procurement",
      level: "Professional",
      summary: "Master the 18-Article MEHA-1999.4, the 6-volume binder set and timed 44-blank Sudoku dispute tribunals. Includes the EDIFACT invoice lab.",
      instructors: ["veronica-sterling"],
      prereqs: ["ORI-100"],
      paceDays: 7,
      modules: [
        {
          id: "m1", title: "The 6-Volume Binder Set", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "Zero-PDF Doctrine (with Veronica 1988 Nordic Sovereign VHS)",
              video: {
                label: "VHS CASE STUDY · TAPE #88-T2 · VERONICA STERLING (NORDIC SOVEREIGN AUDIT)",
                youtubeId: "tM8zwWUD4c8",
              },
              body: [
                "Documentation is distributed exclusively as a 6-volume 3-ring binder set (`DOC-BIND-640`, 18.4 kg). PDFs are not documentation; they are rumours.",
                "Each workshop attendee purchases their own set. Sharing a binder voids the binder.",
              ],
            },
            { id: "l2", title: "Sudoku Arbitration", body: [
              "Contractual disputes under MEHA-1999.4 are resolved by a timed 9×9 Sudoku with 44 blanks. The first party to submit a valid grid prevails. Ties are referred to the next Thursday CAB.",
            ] },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "What is a PDF, per the Zero-PDF Doctrine?", options: ["Documentation", "A rumour", "A binder", "A Form 88-B"], answer: 1 },
            { q: "How many blanks in an arbitration Sudoku?", options: ["17", "44", "81", "None"], answer: 1 },
            { q: "What happens if attendees share a binder?", options: ["Nothing", "The binder is voided", "They get a discount", "They pass automatically"], answer: 1 },
          ] },
        },
        lab("MYST-505"),
      ],
    },
    {
      id: "RCT-999",
      title: "Annual Re-Certification Capstone: 9-Track Restoration & Sputnik Downlink",
      track: "recert",
      level: "Capstone",
      summary: "The capstone for the yearly 48-CBU cycle. Restore a 1600 BPI 9-track tape, lock the 20.005 MHz Sputnik-1 downlink and defend your record before the Final CAB Tribunal.",
      instructors: ["veronica-sterling", "gunther-von-synergien"],
      cert: { sku: "RECERT-ANNUAL-1", name: "Yearly Re-Certification: CPLFA-1999™ / CAMA™ Renewal" },
      prereqs: ["SOA-201", "PRC-505"],
      paceDays: 5,
      modules: [
        {
          id: "m1", title: "9-Track Tape Restoration", type: "lessons", cbus: 4,
          lessons: [
            { id: "l1", title: "Reading 1600 BPI Phase Encoding", body: [
              "Our sovereign archive uses 1600 BPI phase-encoded 9-track reels: eight data tracks plus one odd-parity track. A write ring must be removed before reading; the reel's dignity depends on it.",
              "Tapes are wound tail-out in the Kouvola vault and must acclimatise for 24 hours before mounting.",
            ] },
          ],
          quiz: { passMark: 0.67, maxAttempts: 3, questions: [
            { q: "How many tracks does a 9-track tape have?", options: ["8", "9", "18", "1600"], answer: 1 },
            { q: "What must be removed before reading?", options: ["The label", "The write ring", "The leader", "Nothing"], answer: 1 },
            { q: "How long must a reel acclimatise?", options: ["None", "1 hour", "24 hours", "One fiscal Thursday"], answer: 2 },
          ] },
        },
        lab("MYST-606"),
        {
          id: "m3", title: "Final CAB Tribunal", type: "lessons", cbus: 4,
          lessons: [
            { id: "l1", title: "Defending Your Record", body: [
              "The Final CAB Tribunal reviews your annual CBU ledger. You will be asked to justify every unit. Silence is interpreted as consent to a further twelve-month engagement.",
              "Bring your fax-ready transcript (see Gradebook → Print) and one canary copy of each certificate.",
            ] },
          ],
          quiz: { passMark: 0.8, maxAttempts: 2, questions: [
            { q: "How many CBUs are required per year?", options: ["12", "24", "48", "1,063"], answer: 2 },
            { q: "When do credentials decay without renewal?", options: ["Never", "December 31, 23:59:59 GMT", "On the next Thursday", "After 1,063 days"], answer: 1 },
            { q: "How is silence interpreted at the Tribunal?", options: ["As abstention", "As consent to a further engagement", "As an appeal", "As a Form 88-C"], answer: 1 },
            { q: "Which transcript format does the Tribunal accept?", options: ["PDF", "Fax-ready printout", "JSON", "Verbal summary"], answer: 1 },
            { q: "How many canary copies per certificate?", options: ["0", "1", "3", "As many as feel right"], answer: 1 },
          ] },
        },
      ],
    },
    {
      id: "FRU-350",
      title: "Esoteric Hardware Servicing & Field Replaceable Unit (FRU) Diagnostics",
      track: "hardware",
      level: "Specialist",
      summary: "Hands-on maintenance curriculum for all 9 API Mystifier appliances: hydrocoptic lattice marzelvanes, Exc-C14N girdlesprings, 98 dB SDATA hammer banks, V.17 screech horns, and EBCDIC BOM crystals.",
      instructors: ["gunther-von-synergien", "wolfgang-transaktion", "chadwick-vance"],
      prereqs: ["ORI-100"],
      paceDays: 8,
      modules: [
        {
          id: "m1", title: "Cryogenic Marzelvanes & Exc-C14N Girdlesprings", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "Preventing Side-Fumbling in Q-TAPE-3329™ (1987 VHS Briefing)",
              video: {
                label: "VHS TRAINING · TAPE #87-01 · MYSTIFIER-9000™ & Q-TAPE-3329™ MARZELVANE BRIEFING",
                youtubeId: "Bzlo8371XLU",
              },
              body: [
                "The `Q-TAPE-3329™` dilution cryostat operates at 15 millikelvin. Every 3,329 Ring-LWE handshakes, certified field engineers must replace the six pre-famulated amulite blades of `FRU-QTAPE-01` (Hydrocoptic Lattice Marzelvane Assembly) to eliminate polynomial side-fumbling.",
                "Never substitute generic 304 stainless steel vanes or un-aged Nixie tubes (`FRU-ESB9K-02`); doing so causes immediate Exc-C14N namespace drift and voids MEHA-1999.4 warranty coverage.",
              ],
            },
            {
              id: "l2",
              title: "Replacing Brass Level-5 Keylocks & Sapphire MD2 S-Boxes",
              body: [
                "After any Change Advisory Board audit, the seven-pin brass tumbler (`FRU-ESB9K-03`) must be re-sealed with 200 grams of Kouvola crimson sealing wax.",
                "If a `Q-TAPE-3329™` is accidentally exposed to modern SHA-256 traffic, flush the cryostat and install a fresh RFC 1319 Pi-Digit Sapphire S-Box Cartridge (`FRU-QTAPE-03`).",
              ],
            },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "At what interval must FRU-QTAPE-01 (Hydrocoptic Lattice Marzelvane Assembly) be replaced?", options: ["Every 100 handshakes", "Every 3,329 handshakes", "Every 10 years", "Never"], answer: 1 },
            { q: "What material are the six marzelvane blades milled from?", options: ["Pre-famulated amulite", "ABS plastic", "Recycled JSON", "Cast iron"], answer: 0 },
            { q: "What triggers mandatory replacement of FRU-QTAPE-03 (Sapphire MD2 S-Box)?", options: ["Low toner", "SHA-256 exposure", "A power outage", "Daylight saving time"], answer: 1 },
            { q: "Which item ships with FRU-ESB9K-03 to reseal Cruelty Level 5?", options: ["A USB dongle", "200 g of Kouvola crimson sealing wax", "A hex key", "A PDF manual"], answer: 1 },
          ] },
        },
        {
          id: "m2", title: "EBCDIC BOM Crystals, 9-Track Rings & 98 dB Acoustics", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "EBCDIC-037-PRO™ Crystals & 1600 BPI Tape Vault Servicing (1985 VHS)",
              video: {
                label: "VHS TRAINING · TAPE #85-05 · GORDON McALLISTER (EBCDIC-037 & 9-TRACK GOVERNANCE)",
                youtubeId: "NalJTzO1BVE",
              },
              body: [
                "The `CP037-DB25` inline BOM injector relies on a 4.77 MHz quartz crystal (`FRU-CP037-01`) to prepend `EF BB BF` and mercury-wetted reed relays (`FRU-CP037-02`) that audibly clatter on every `0x0E`/`0x0F` shift boundary.",
                "Never attempt to hot-unplug a `CP037-DB25`: its 24K gold Centronics shear bolts (`FRU-CP037-03`) are calibrated to snap off cleanly inside the chassis to defend enterprise uptime.",
              ],
            },
            {
              id: "l2",
              title: "Acoustic Governance: 98 dB Greenbar Hammers & V.17 Screech Horns",
              body: [
                "If a `SAP-IDOC-1063™` line printer drops below 95 dB(A), your steering committee can no longer hear billing occur. Re-tension the 132-column ballistic hammer bank (`FRU-IDOC-01`) and check the MANDT-800 auto-shear sprockets (`FRU-IDOC-02`).",
                "Pair with `FRU-FAXG3-01` (V.17 14.4 kbps Audible Screech Resonator Horn) so SOC 2 handshakes project at a compliant 86 dB across Cage 12.",
              ],
            },
          ],
          quiz: { passMark: 0.75, maxAttempts: 3, questions: [
            { q: "What happens if an engineer tries to hot-unplug the EBCDIC-037-PRO dongle?", options: ["It falls back to USB-C", "Its 24K shear bolts snap cleanly off", "It emits valid JSON", "It reboots the printer"], answer: 1 },
            { q: "What frequency quartz crystal drives FRU-CP037-01?", options: ["2.4 GHz", "4.77 MHz", "20.005 MHz", "60 Hz"], answer: 1 },
            { q: "What minimum acoustic presence is SAP-IDOC-1063 calibrated to sustain?", options: ["Whisper quiet (20 dB)", "98 dB(A)", "55 dB(A)", "Muted over HTTPS"], answer: 1 },
          ] },
        },
      ],
    },
    {
      id: "AUD-410",
      title: "Executive Mains Sovereignty & Audiophile Interconnect Governance",
      track: "hardware",
      level: "Executive",
      summary: "Master directional copper burn-in, cryo-treated 11 kg power cords, 1.8-second SOAP-validated HDMI latency, and hand-thrown Kouvola ceramic cable levitation.",
      instructors: ["chadwick-vance", "theodora-ontology", "rex-iverson-kowalski"],
      prereqs: ["ORI-100"],
      paceDays: 5,
      modules: [
        {
          id: "m1", title: "Eliminating Electron Anxiety & Directional XML-HDMI", type: "lessons", cbus: 4,
          lessons: [
            {
              id: "l1",
              title: "Mains Sovereignty & 9 cm Ceramic Levitation (1989 VHS Masterclass)",
              video: {
                label: "VHS MASTERCLASS · TAPE #89-04 · BIFF VANCE-KOWALSKI (ZERO ELECTRON ANXIETY)",
                youtubeId: "DeDYFPrfPv4",
              },
              body: [
                "Utility electricity travels up to 400 km over non-directional aluminum lines, arriving in your server room anxious and un-canonicalized. `MAINS-SOVEREIGN™` (`HIFI-PWR-SOV`) remedies the final 2 metres with 11 kg of cryo-treated copper and a seven-layer shield including Group 3 thermal fax paper.",
                "Every cord must rest on `LEVITAS™` ceramic cable elevators (`HIFI-LIFT-4`), hand-thrown in Kouvola from Wi-Fi-free clay to maintain 9 cm of triboelectric carpet clearance.",
              ],
            },
            {
              id: "l2",
              title: "Why 1.8 Seconds of SOAP HDMI Latency Sounds 'More Analogue'",
              body: [
                "`HDMI-XML 1999™` (`HIFI-HDMI-XML`) wraps every video frame in a 12-namespace SOAP envelope and runs inline XSD validation before the monitor may illuminate a pixel.",
                "Golden-ear executive committees consistently report blacker bits, wider 1080i soundstages, and 12% warmer namespace declarations after the mandatory 400-hour burn-in.",
              ],
            },
          ],
          quiz: { passMark: 0.67, maxAttempts: 3, questions: [
            { q: "Which unconventional shielding layer is built into MAINS-SOVEREIGN™?", options: ["Lead foil", "Archival Group 3 thermal fax paper", "Fiberglass", "Unshielded twisted pair"], answer: 1 },
            { q: "How high do LEVITAS™ ceramic cable elevators lift cables above carpet noise?", options: ["1 cm", "9 cm", "1 meter", "Flush with the carpet"], answer: 1 },
            { q: "How much inline XSD validation latency does HDMI-XML 1999™ add per frame?", options: ["0 ms", "1.8 seconds", "14 seconds", "One fiscal Thursday"], answer: 1 },
          ] },
        },
      ],
    },
  ];

  const PATHS = [
    { id: "PATH-CPLFA", title: "Legacy Friction Architect Track", summary: "From Form 88-B to the Final CAB Tribunal. Recommended for anyone whose re-certification lapses on December 31.", courses: ["ORI-100", "SOA-201", "PRC-505", "RCT-999"] },
    { id: "PATH-SEMANTIC", title: "Semantic Mainframe Track", summary: "Z-to-A namespaces, 1,063-byte IDocs and True Web 3.0, in that order and no other.", courses: ["ORI-100", "XML-202", "OWL-404"] },
    { id: "PATH-GLYPH", title: "Glyph & Lab Practitioner Track", summary: "Right-to-left APL followed by all six Academy labs. Buckling-spring keyboard strongly advised.", courses: ["ORI-100", "APL-303", "ACAD-600"] },
    { id: "PATH-HARDWARE", title: "Esoteric Hardware & Field Servicing Track", summary: "Hands-on VHS certification covering all 26 esoteric FRUs, marzelvane replacement, EBCDIC BOM crystals, and mains sovereignty.", courses: ["ORI-100", "FRU-350", "AUD-410"] },
  ];

  const COURSE_BY_ID = Object.fromEntries(COURSES.map((c) => [c.id, c]));

  /* ------------------------------------------------------------------------
     §2 STORAGE (localStorage-compatible adapter; all access is try/catch'd)
     ------------------------------------------------------------------------ */
  let storage = null;
  let clock = () => Date.now();

  function readJSON(key) {
    try {
      const raw = storage && storage.getItem(key);
      if (!raw) return null;
      const v = JSON.parse(raw);
      return v && typeof v === "object" ? v : null;
    } catch {
      return null;
    }
  }
  function writeJSON(key, val) {
    try {
      storage && storage.setItem(key, JSON.stringify(val));
      return true;
    } catch {
      return false;
    }
  }

  function uid(prefix) {
    return prefix + "-" + clock().toString(36).toUpperCase() + "-" + Math.random().toString(36).slice(2, 7).toUpperCase();
  }
  const iso = (t) => new Date(t == null ? clock() : t).toISOString();

  function emptyLearner(fields) {
    return {
      id: uid("LRN"),
      name: String(fields.name || "").trim() || "Unnamed Architect",
      org: String(fields.org || "").trim(),
      role: String(fields.role || "").trim(),
      createdAt: iso(),
      lastActive: iso(),
      enrollments: {},
      lessonsDone: {},
      quizAttempts: {},
      extraAttempts: {},
      certificates: [],
      resume: {},
      assignments: {},
    };
  }

  function normalizeLearner(l) {
    for (const k of ["enrollments", "lessonsDone", "quizAttempts", "extraAttempts", "resume", "assignments"]) {
      if (!l[k] || typeof l[k] !== "object" || Array.isArray(l[k])) l[k] = {};
    }
    if (!Array.isArray(l.certificates)) l.certificates = [];
    return l;
  }

  function loadState() {
    const s = readJSON(LMS_KEY) || {};
    const state = {
      version: 1,
      activeLearnerId: typeof s.activeLearnerId === "string" ? s.activeLearnerId : null,
      adminMode: !!s.adminMode,
      learners: s.learners && typeof s.learners === "object" ? s.learners : {},
      announcements: Array.isArray(s.announcements) ? s.announcements : [],
      requests: Array.isArray(s.requests) ? s.requests : [],
    };
    Object.values(state.learners).forEach(normalizeLearner);
    if (state.activeLearnerId && !state.learners[state.activeLearnerId]) state.activeLearnerId = null;
    if (!state.activeLearnerId) state.activeLearnerId = Object.keys(state.learners)[0] || null;
    return state;
  }
  function saveState(state) {
    return writeJSON(LMS_KEY, state);
  }

  // Academy-owned key. Shape: { version:1, activeLearner:"<id>|anonymous", passed:{ "<id>":{ "MYST-101":"<iso>" } } }
  function loadAcademy() {
    const a = readJSON(ACADEMY_KEY) || {};
    return {
      version: 1,
      activeLearner: typeof a.activeLearner === "string" ? a.activeLearner : ANON,
      passed: a.passed && typeof a.passed === "object" ? a.passed : {},
    };
  }
  function saveAcademy(a) {
    return writeJSON(ACADEMY_KEY, a);
  }
  function labsFor(learnerId) {
    const bucket = loadAcademy().passed[learnerId];
    return bucket && typeof bucket === "object" ? bucket : {};
  }
  function labPassedAt(learnerId, labId) {
    return labsFor(learnerId)[labId] || null;
  }
  // Used only by tests / admin tooling; real passes are recorded by academy.js.
  function recordLabPass(learnerId, labId, when) {
    const a = loadAcademy();
    a.passed[learnerId] = a.passed[learnerId] || {};
    if (!a.passed[learnerId][labId]) a.passed[learnerId][labId] = when || iso();
    saveAcademy(a);
  }
  function syncAcademyActive(state) {
    const a = loadAcademy();
    const want = state.activeLearnerId || ANON;
    if (a.activeLearner !== want) {
      a.activeLearner = want;
      saveAcademy(a);
    }
  }

  /* ------------------------------------------------------------------------
     §3 LEARNERS
     ------------------------------------------------------------------------ */
  function activeLearner(state) {
    return state.learners[state.activeLearnerId] || null;
  }

  function createLearner(state, fields) {
    const l = emptyLearner(fields);
    const isFirst = Object.keys(state.learners).length === 0;
    state.learners[l.id] = l;
    if (isFirst) {
      // Adopt lab passes made in the Academy before any LMS profile existed.
      const a = loadAcademy();
      if (a.passed[ANON] && Object.keys(a.passed[ANON]).length) {
        a.passed[l.id] = Object.assign({}, a.passed[ANON], a.passed[l.id] || {});
        delete a.passed[ANON];
        saveAcademy(a);
      }
    }
    setActiveLearner(state, l.id);
    return l;
  }

  function updateLearner(state, id, fields) {
    const l = state.learners[id];
    if (!l) return null;
    for (const k of ["name", "org", "role"]) {
      if (k in fields) l[k] = String(fields[k] || "").trim();
    }
    if (!l.name) l.name = "Unnamed Architect";
    saveState(state);
    return l;
  }

  function setActiveLearner(state, id) {
    if (id && !state.learners[id]) return false;
    state.activeLearnerId = id || null;
    if (id) state.learners[id].lastActive = iso();
    saveState(state);
    syncAcademyActive(state);
    return true;
  }

  function clearLabBucket(learnerId) {
    const a = loadAcademy();
    if (a.passed[learnerId]) {
      delete a.passed[learnerId];
      saveAcademy(a);
    }
  }

  function resetLearner(state, id) {
    const l = state.learners[id];
    if (!l) return false;
    Object.assign(l, { enrollments: {}, lessonsDone: {}, quizAttempts: {}, extraAttempts: {}, certificates: [], resume: {}, assignments: {} });
    state.requests = state.requests.filter((r) => r.learnerId !== id);
    clearLabBucket(id);
    saveState(state);
    return true;
  }

  function deleteLearner(state, id) {
    if (!state.learners[id]) return false;
    delete state.learners[id];
    state.requests = state.requests.filter((r) => r.learnerId !== id);
    clearLabBucket(id);
    if (state.activeLearnerId === id) state.activeLearnerId = Object.keys(state.learners)[0] || null;
    saveState(state);
    syncAcademyActive(state);
    return true;
  }

  /* ------------------------------------------------------------------------
     §4 PROGRESS, PREREQUISITES, ENROLMENT
     ------------------------------------------------------------------------ */
  const lessonKey = (cid, mi, li) => `${cid}/${mi}/${li}`;
  const quizKey = (cid, mi) => `${cid}/${mi}`;

  function attemptsAllowed(learner, course, mi) {
    const m = course.modules[mi];
    if (!m || !m.quiz) return 0;
    return m.quiz.maxAttempts + (Number(learner.extraAttempts[quizKey(course.id, mi)]) || 0);
  }

  function moduleStatus(learner, course, mi) {
    const m = course.modules[mi];
    if (m.type === "lab") {
      const at = labPassedAt(learner.id, m.labId);
      return { type: "lab", done: !!at, doneAt: at, units: 1, unitsDone: at ? 1 : 0 };
    }
    const lessonsDone = m.lessons.filter((ls, li) => learner.lessonsDone[lessonKey(course.id, mi, li)]).length;
    const attempts = learner.quizAttempts[quizKey(course.id, mi)] || [];
    const passAttempt = attempts.find((a) => a.passed) || null;
    const allowed = attemptsAllowed(learner, course, mi);
    const used = attempts.length;
    return {
      type: "lessons",
      lessonsDone,
      lessonsTotal: m.lessons.length,
      attempts,
      attemptsUsed: used,
      attemptsAllowed: allowed,
      attemptsLeft: Math.max(0, allowed - used),
      quizPassed: !!passAttempt,
      quizLocked: !passAttempt && used >= allowed,
      best: attempts.reduce((b, a) => Math.max(b, a.pct), 0),
      done: !!passAttempt && lessonsDone === m.lessons.length,
      doneAt: passAttempt ? passAttempt.at : null,
      units: m.lessons.length + 1,
      unitsDone: lessonsDone + (passAttempt ? 1 : 0),
    };
  }

  function courseProgress(learner, course) {
    let units = 0, unitsDone = 0, modulesDone = 0;
    course.modules.forEach((m, mi) => {
      const s = moduleStatus(learner, course, mi);
      units += s.units;
      unitsDone += s.unitsDone;
      if (s.done) modulesDone++;
    });
    return { units, unitsDone, modulesDone, modulesTotal: course.modules.length, pct: units ? Math.round((unitsDone / units) * 100) : 0, allDone: modulesDone === course.modules.length };
  }

  function isCompleted(learner, courseId) {
    const e = learner.enrollments[courseId];
    return !!(e && e.completedAt);
  }

  function prereqStatus(learner, course) {
    const missing = course.prereqs.filter((p) => !isCompleted(learner, p));
    return { ok: missing.length === 0, missing };
  }

  function courseState(learner, course) {
    const e = learner.enrollments[course.id];
    if (e && e.completedAt) return "completed";
    if (e) return "enrolled";
    return prereqStatus(learner, course).ok ? "available" : "locked";
  }

  function enroll(state, learner, courseId) {
    const course = COURSE_BY_ID[courseId];
    if (!course) return { ok: false, error: "Unknown course." };
    if (learner.enrollments[courseId]) return { ok: false, error: "Already enrolled." };
    const pre = prereqStatus(learner, course);
    if (!pre.ok) return { ok: false, error: `Enrolment blocked (E-8801): prerequisite${pre.missing.length > 1 ? "s" : ""} not completed: ${pre.missing.join(", ")}.` };
    const asg = learner.assignments[courseId];
    learner.enrollments[courseId] = { enrolledAt: iso(), dueAt: asg ? asg.dueAt : null, completedAt: null };
    checkCompletion(state, learner, courseId);
    saveState(state);
    return { ok: true };
  }

  function unenroll(state, learner, courseId) {
    const e = learner.enrollments[courseId];
    if (!e) return { ok: false, error: "Not enrolled." };
    if (e.completedAt) return { ok: false, error: "Completed courses cannot be withdrawn; the canary copy has already been filed." };
    delete learner.enrollments[courseId];
    saveState(state);
    return { ok: true };
  }

  function setLessonDone(state, learner, courseId, mi, li, done) {
    const course = COURSE_BY_ID[courseId];
    if (!course || !learner.enrollments[courseId]) return { ok: false, error: "Enrol first." };
    const m = course.modules[mi];
    if (!m || m.type !== "lessons" || !m.lessons[li]) return { ok: false, error: "No such lesson." };
    const k = lessonKey(courseId, mi, li);
    if (done) learner.lessonsDone[k] = learner.lessonsDone[k] || iso();
    else delete learner.lessonsDone[k];
    checkCompletion(state, learner, courseId);
    saveState(state);
    return { ok: true };
  }

  function setResume(state, learner, courseId, mi, li) {
    const cur = learner.resume[courseId];
    if (cur && cur.mi === mi && String(cur.li) === String(li)) return; // no-op: avoids cross-tab storage ping-pong
    learner.resume[courseId] = { mi, li, at: iso() };
    learner.lastActive = iso();
    saveState(state);
  }

  function submitQuiz(state, learner, courseId, mi, answers) {
    const course = COURSE_BY_ID[courseId];
    if (!course || !learner.enrollments[courseId]) return { ok: false, error: "Enrol first." };
    const m = course.modules[mi];
    if (!m || !m.quiz) return { ok: false, error: "This module has no quiz." };
    const st = moduleStatus(learner, course, mi);
    if (st.lessonsDone < st.lessonsTotal) return { ok: false, error: "Complete every lesson in this module before attempting the quiz." };
    if (st.quizPassed) return { ok: false, error: "Quiz already passed. Re-attempts after a pass require Form 88-D, which does not exist." };
    if (st.attemptsLeft <= 0) return { ok: false, error: "No attempts remaining. File a Form 88-B Attempt Reinstatement Request." };
    const qs = m.quiz.questions;
    if (!Array.isArray(answers) || answers.length !== qs.length || answers.some((a) => a == null || a === "")) {
      return { ok: false, error: "Answer every question. Blank answers are reported to the CAB as abstentions." };
    }
    const perQuestion = qs.map((q, i) => Number(answers[i]) === q.answer);
    const score = perQuestion.filter(Boolean).length;
    const pct = Math.round((score / qs.length) * 100);
    const passed = score / qs.length >= m.quiz.passMark - 1e-9;
    const attempt = { at: iso(), score, total: qs.length, pct, passed, answers: answers.map(Number) };
    const k = quizKey(courseId, mi);
    learner.quizAttempts[k] = (learner.quizAttempts[k] || []).concat(attempt);
    learner.lastActive = iso();
    const completed = checkCompletion(state, learner, courseId);
    saveState(state);
    return { ok: true, attempt, perQuestion, passed, attemptsLeft: Math.max(0, attemptsAllowed(learner, course, mi) - learner.quizAttempts[k].length), courseCompleted: completed };
  }

  // Returns the issued certificate when the course transitions to completed.
  function checkCompletion(state, learner, courseId) {
    const e = learner.enrollments[courseId];
    const course = COURSE_BY_ID[courseId];
    if (!e || e.completedAt || !course) return null;
    if (!courseProgress(learner, course).allDone) return null;
    e.completedAt = iso();
    return issueCertificate(learner, course, e.completedAt);
  }

  function syncAllCompletions(state, learner) {
    const issued = [];
    Object.keys(learner.enrollments).forEach((cid) => {
      const c = checkCompletion(state, learner, cid);
      if (c) issued.push(c);
    });
    if (issued.length) saveState(state);
    return issued;
  }

  /* ------------------------------------------------------------------------
     §5 CERTIFICATES & VERIFICATION
     Format: MYST-<COURSE-ID>-<YEAR>-<HASH7><CHECK>   e.g. MYST-SOA-201-2026-0K3J9QAX
     ------------------------------------------------------------------------ */
  const B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  function fnv1a(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h >>> 0;
  }
  function checkChar(body) {
    let sum = 0;
    for (let i = 0; i < body.length; i++) sum = (sum * 31 + body.charCodeAt(i) * (i + 1)) % 1000003;
    return B36[sum % 36];
  }
  function makeCertId(learnerId, courseId, issuedAt) {
    const hash = fnv1a(`${learnerId}|${courseId}|${issuedAt}`).toString(36).toUpperCase().padStart(7, "0").slice(-7);
    const body = `MYST-${courseId}-${new Date(issuedAt).getUTCFullYear()}-${hash}`;
    return body + checkChar(body);
  }
  function normalizeCertId(raw) {
    return String(raw || "").toUpperCase().replace(/\s+/g, "");
  }
  function certIdWellFormed(id) {
    const m = /^(MYST-[A-Z]{3,4}-\d{3}-\d{4}-[0-9A-Z]{7})([0-9A-Z])$/.exec(id);
    if (!m) return "malformed";
    return checkChar(m[1]) === m[2] ? "ok" : "checksum";
  }

  function issueCertificate(learner, course, when) {
    const existing = learner.certificates.find((c) => c.courseId === course.id);
    if (existing) return existing;
    const issuedAt = when || iso();
    const cert = {
      id: makeCertId(learner.id, course.id, issuedAt),
      courseId: course.id,
      learnerId: learner.id,
      holder: learner.name,
      org: learner.org,
      issuedAt,
      credential: course.cert ? course.cert.name : `Certificate of Completion — ${course.title}`,
      sku: course.cert ? course.cert.sku : null,
    };
    learner.certificates.push(cert);
    return cert;
  }

  function verifyCertificate(state, raw) {
    const id = normalizeCertId(raw);
    if (!id) return { status: "empty", id };
    const wf = certIdWellFormed(id);
    if (wf !== "ok") return { status: wf, id };
    for (const l of Object.values(state.learners)) {
      const cert = l.certificates.find((c) => c.id === id);
      if (cert) return { status: "valid", id, cert, learner: l, course: COURSE_BY_ID[cert.courseId] };
    }
    return { status: "unknown", id };
  }

  /* ------------------------------------------------------------------------
     §6 CBU LEDGER, DEADLINES, PATHS
     ------------------------------------------------------------------------ */
  function cbuLedger(learner) {
    const rows = [];
    COURSES.forEach((course) => {
      course.modules.forEach((m, mi) => {
        if (m.type !== "lessons") return;
        const pass = (learner.quizAttempts[quizKey(course.id, mi)] || []).find((a) => a.passed);
        if (pass) rows.push({ at: pass.at, cbus: m.cbus, source: `${course.id} · ${m.title} (quiz)`, kind: "quiz", courseId: course.id });
      });
    });
    // Each Academy lab counts exactly once, however many courses include it.
    Object.entries(labsFor(learner.id)).forEach(([labId, at]) => {
      if (LABS[labId]) rows.push({ at, cbus: LAB_CBUS, source: `Academy Lab ${labId} · ${LABS[labId].short}`, kind: "lab", courseId: null });
    });
    return rows.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
  }

  function recertDeadline(now) {
    const y = new Date(now == null ? clock() : now).getUTCFullYear();
    return Date.UTC(y, 11, 31, 23, 59, 59);
  }

  function cbuSummary(learner, now) {
    const t = now == null ? clock() : now;
    const year = new Date(t).getUTCFullYear();
    const ledger = cbuLedger(learner);
    const total = ledger.reduce((s, r) => s + r.cbus, 0);
    const thisYear = ledger.filter((r) => new Date(r.at).getUTCFullYear() === year).reduce((s, r) => s + r.cbus, 0);
    const deadline = recertDeadline(t);
    return { total, thisYear, required: CBU_REQUIREMENT, remaining: Math.max(0, CBU_REQUIREMENT - thisYear), deadline, daysLeft: Math.ceil((deadline - t) / DAY), compliant: thisYear >= CBU_REQUIREMENT };
  }

  function deadlineStatus(due, done, now) {
    if (done) return "done";
    if (due < now) return "overdue";
    if (due - now <= 3 * DAY) return "soon";
    return "upcoming";
  }

  function deadlines(learner, now) {
    const t = now == null ? clock() : now;
    const items = [];
    Object.entries(learner.enrollments).forEach(([cid, e]) => {
      const course = COURSE_BY_ID[cid];
      if (!course) return;
      const start = Date.parse(e.enrolledAt);
      const courseDue = e.dueAt ? Date.parse(e.dueAt) : start + course.modules.length * course.paceDays * DAY;
      course.modules.forEach((m, mi) => {
        let due = start + (mi + 1) * course.paceDays * DAY;
        if (due > courseDue) due = courseDue;
        const st = moduleStatus(learner, course, mi);
        items.push({ due, kind: "module", courseId: cid, mi, title: `${cid} · ${m.title}`, status: deadlineStatus(due, st.done, t) });
      });
      items.push({ due: courseDue, kind: e.dueAt ? "assignment" : "course", courseId: cid, title: `${cid} · Course completion${e.dueAt ? " (assigned)" : ""}`, status: deadlineStatus(courseDue, !!e.completedAt, t) });
    });
    Object.entries(learner.assignments).forEach(([cid, a]) => {
      if (learner.enrollments[cid] || !COURSE_BY_ID[cid]) return;
      const due = Date.parse(a.dueAt);
      items.push({ due, kind: "assignment", courseId: cid, title: `${cid} · Assigned — not yet enrolled`, status: deadlineStatus(due, false, t) });
    });
    const cbu = cbuSummary(learner, t);
    items.push({ due: cbu.deadline, kind: "recert", courseId: null, title: `Annual re-certification: ${cbu.thisYear} / ${CBU_REQUIREMENT} CBUs filed`, status: deadlineStatus(cbu.deadline, cbu.compliant, t) });
    return items.sort((a, b) => a.due - b.due);
  }

  function pathProgress(learner, path) {
    const done = path.courses.filter((cid) => isCompleted(learner, cid)).length;
    const next = path.courses.find((cid) => !isCompleted(learner, cid)) || null;
    return { done, total: path.courses.length, pct: Math.round((done / path.courses.length) * 100), next, complete: !next };
  }

  /* ------------------------------------------------------------------------
     §7 ANNOUNCEMENTS, FORM 88-B REQUESTS, ASSIGNMENTS (instructor)
     ------------------------------------------------------------------------ */
  function addAnnouncement(state, { title, body, priority }) {
    title = String(title || "").trim();
    if (!title) return { ok: false, error: "An announcement needs a title. The CAB will not read an untitled memo." };
    const a = { id: uid("ANN"), title, body: String(body || "").trim(), priority: priority === "urgent" ? "urgent" : "routine", at: iso() };
    state.announcements.unshift(a);
    saveState(state);
    return { ok: true, announcement: a };
  }
  function deleteAnnouncement(state, id) {
    state.announcements = state.announcements.filter((a) => a.id !== id);
    saveState(state);
  }

  function fileReinstatement(state, learner, courseId, mi) {
    const k = quizKey(courseId, mi);
    if (state.requests.some((r) => r.learnerId === learner.id && r.key === k && r.status === "pending")) {
      return { ok: false, error: "A Form 88-B for this quiz is already in the intake tray." };
    }
    const r = { id: uid("88B"), learnerId: learner.id, courseId, mi, key: k, at: iso(), status: "pending" };
    state.requests.push(r);
    saveState(state);
    return { ok: true, request: r };
  }
  function resolveRequest(state, id, approve) {
    const r = state.requests.find((x) => x.id === id);
    if (!r || r.status !== "pending") return { ok: false, error: "No such pending request." };
    r.status = approve ? "approved" : "denied";
    r.resolvedAt = iso();
    const l = state.learners[r.learnerId];
    if (approve && l) l.extraAttempts[r.key] = (Number(l.extraAttempts[r.key]) || 0) + 1;
    saveState(state);
    return { ok: true, request: r };
  }

  function assignCourse(state, learnerId, courseId, dueAt) {
    const l = state.learners[learnerId];
    if (!l || !COURSE_BY_ID[courseId]) return { ok: false, error: "Unknown learner or course." };
    const t = Date.parse(dueAt);
    if (!Number.isFinite(t)) return { ok: false, error: "Provide a valid due date." };
    const d = iso(t);
    l.assignments[courseId] = { dueAt: d, assignedAt: iso() };
    if (l.enrollments[courseId] && !l.enrollments[courseId].completedAt) l.enrollments[courseId].dueAt = d;
    saveState(state);
    return { ok: true };
  }

  /* ------------------------------------------------------------------------
     §8 TRANSCRIPT & CSV
     ------------------------------------------------------------------------ */
  function transcriptRows(learner) {
    const rows = [];
    Object.entries(learner.enrollments).forEach(([cid, e]) => {
      const c = COURSE_BY_ID[cid];
      if (!c) return;
      const p = courseProgress(learner, c);
      rows.push({ type: "COURSE", courseId: cid, item: c.title, date: e.completedAt || e.enrolledAt, attempt: "", score: "", pct: p.pct, result: e.completedAt ? "COMPLETED" : "IN PROGRESS", cbus: "" });
    });
    COURSES.forEach((c) => {
      c.modules.forEach((m, mi) => {
        if (m.type !== "lessons") return;
        (learner.quizAttempts[quizKey(c.id, mi)] || []).forEach((a, i) => {
          rows.push({ type: "QUIZ", courseId: c.id, item: m.title, date: a.at, attempt: i + 1, score: `${a.score}/${a.total}`, pct: a.pct, result: a.passed ? "PASS" : "FAIL", cbus: a.passed ? m.cbus : 0 });
        });
      });
    });
    Object.entries(labsFor(learner.id)).forEach(([labId, at]) => {
      if (LABS[labId]) rows.push({ type: "LAB", courseId: labId, item: LABS[labId].title, date: at, attempt: "", score: "", pct: 100, result: "PASS", cbus: LAB_CBUS });
    });
    learner.certificates.forEach((ct) => {
      rows.push({ type: "CERTIFICATE", courseId: ct.courseId, item: ct.credential, date: ct.issuedAt, attempt: "", score: ct.id, pct: "", result: "ISSUED", cbus: "" });
    });
    return rows.sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
  }

  function csvCell(v) {
    let s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // neutralise spreadsheet formula injection
    return /[",\r\n']/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }
  function transcriptCSV(learner) {
    const head = ["Learner", "Organisation", "Role", "Type", "Course/Lab", "Item", "Date (UTC)", "Attempt", "Score / Cert ID", "Percent", "Result", "CBUs"];
    const lines = [head.map(csvCell).join(",")];
    transcriptRows(learner).forEach((r) => {
      lines.push([learner.name, learner.org, learner.role, r.type, r.courseId, r.item, r.date, r.attempt, r.score, r.pct, r.result, r.cbus].map(csvCell).join(","));
    });
    return lines.join("\r\n") + "\r\n";
  }

  /* ------------------------------------------------------------------------
     §9 PUBLIC CORE API (used by the UI below and by offline tests)
     ------------------------------------------------------------------------ */
  const core = {
    LMS_KEY, ACADEMY_KEY, ANON, CBU_REQUIREMENT, LAB_CBUS, LABS, COURSES, PATHS, COURSE_BY_ID, TRACKS,
    init(storageImpl, clockImpl) { storage = storageImpl; if (clockImpl) clock = clockImpl; },
    loadState, saveState, loadAcademy, labsFor, labPassedAt, recordLabPass, syncAcademyActive,
    activeLearner, createLearner, updateLearner, setActiveLearner, resetLearner, deleteLearner,
    moduleStatus, courseProgress, isCompleted, prereqStatus, courseState, enroll, unenroll,
    setLessonDone, setResume, submitQuiz, checkCompletion, syncAllCompletions, attemptsAllowed,
    makeCertId, certIdWellFormed, verifyCertificate, normalizeCertId,
    cbuLedger, cbuSummary, recertDeadline, deadlines, pathProgress,
    addAnnouncement, deleteAnnouncement, fileReinstatement, resolveRequest, assignCourse,
    transcriptRows, transcriptCSV, csvCell, lessonKey, quizKey,
  };
  root.MystifierLMS = core;
  if (typeof module !== "undefined" && module.exports) module.exports = core;

  if (typeof document === "undefined") return; // headless / test environment: no UI

  /* ------------------------------------------------------------------------
     §10 UI HELPERS
     ------------------------------------------------------------------------ */
  try { core.init(root.localStorage); } catch { core.init(null); }

  let state = loadState();
  const $ = (sel, el) => (el || document).querySelector(sel);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
  const rich = (s) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");
  const fmtDate = (t) => (t ? new Date(t).toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" }) : "—");
  const fmtDateTime = (t) => (t ? new Date(t).toLocaleString("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) + " UTC" : "—");

  function trainer(slug) {
    const list = Array.isArray(root.MYSTIFIER_CONSULTANTS) ? root.MYSTIFIER_CONSULTANTS : [];
    const t = list.find((x) => x.slug === slug);
    return t ? { slug, name: t.name, photo: t.photo, role: t.role, rate: t.rate } : { slug, name: FALLBACK_TRAINERS[slug] || slug, photo: null, role: "", rate: "" };
  }
  const courseCbus = (c) => c.modules.reduce((s, m) => s + (m.type === "lab" ? LAB_CBUS : m.cbus), 0);
  const learnerRoute = (c, mi, li) => `#/learn/${c.id}/${mi}/${li}`;

  function progressBar(pct, label) {
    return `<div class="lms-progress"><progress max="100" value="${pct}" aria-label="${esc(label)}">${pct}%</progress><span>${pct}%</span></div>`;
  }
  const STATUS_LABEL = { completed: "COMPLETED", enrolled: "ENROLLED", available: "AVAILABLE", locked: "LOCKED — PREREQUISITES", overdue: "OVERDUE", soon: "DUE SOON", upcoming: "UPCOMING", done: "DONE" };
  const statusPill = (s) => `<span class="lms-pill lms-pill-${s}">${STATUS_LABEL[s] || esc(s)}</span>`;

  function announce(msg) {
    const live = $("#lmsLive");
    if (!live) return;
    live.textContent = "";
    setTimeout(() => { live.textContent = msg; }, 30);
  }
  let toastTimer = null;
  function toast(msg, kind) {
    const el = $("#lmsToast");
    if (!el) return;
    el.textContent = msg;
    el.className = "lms-toast show" + (kind ? " lms-toast-" + kind : "");
    announce(msg);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = "lms-toast"; }, 4200);
  }

  function wrapWords(text, max) {
    const words = String(text).split(/\s+/);
    const lines = [];
    let cur = "";
    words.forEach((w) => {
      if ((cur + " " + w).trim().length > max && cur) { lines.push(cur); cur = w; }
      else cur = (cur + " " + w).trim();
    });
    if (cur) lines.push(cur);
    return lines.slice(0, 3);
  }

  function certSVG(cert) {
    const course = COURSE_BY_ID[cert.courseId];
    const signers = course ? course.instructors.slice(0, 2).map((s) => trainer(s).name) : [];
    const credLines = wrapWords(cert.credential, 52);
    const tspans = credLines.map((ln, i) => `<tspan x="500" dy="${i ? 34 : 0}">${esc(ln)}</tspan>`).join("");
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 700" role="img" aria-labelledby="ct-${esc(cert.id)}" class="lms-cert-svg">
  <title id="ct-${esc(cert.id)}">Certificate ${esc(cert.id)} awarded to ${esc(cert.holder)} for ${esc(cert.credential)}</title>
  <rect width="1000" height="700" fill="#fffdf6"/>
  <rect x="18" y="18" width="964" height="664" fill="none" stroke="#0a1f44" stroke-width="6"/>
  <rect x="34" y="34" width="932" height="632" fill="none" stroke="#855200" stroke-width="2" stroke-dasharray="10 6"/>
  <text x="500" y="98" text-anchor="middle" font-family="Archivo, Arial, sans-serif" font-weight="900" font-size="30" fill="#0a1f44" letter-spacing="4">API MYSTIFIER™ MIDDLEWARE ACADEMY</text>
  <text x="500" y="132" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="14" fill="#4b5870">LMS-1999™ · OFFICE OF CONTINUING BUREAUCRACY · KOUVOLA BUNKER ANNEX</text>
  <text x="500" y="200" text-anchor="middle" font-family="Georgia, serif" font-style="italic" font-size="24" fill="#273449">This is to certify, in triplicate, that</text>
  <text x="500" y="262" text-anchor="middle" font-family="Archivo, Arial, sans-serif" font-weight="800" font-size="44" fill="#0f4c81">${esc(cert.holder)}</text>
  <text x="500" y="296" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="15" fill="#4b5870">${esc(cert.org || "Independent Architect (No Org on File)")}</text>
  <text x="500" y="346" text-anchor="middle" font-family="Georgia, serif" font-style="italic" font-size="22" fill="#273449">has satisfied every module, quiz and lab of</text>
  <text x="500" y="396" text-anchor="middle" font-family="Archivo, Arial, sans-serif" font-weight="800" font-size="26" fill="#0a1f44">${tspans}</text>
  <text x="500" y="${430 + (credLines.length - 1) * 34}" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="14" fill="#855200">${esc(cert.courseId)}${cert.sku ? " · SKU " + esc(cert.sku) : ""} · ISSUED ${esc(fmtDate(cert.issuedAt).toUpperCase())}</text>
  <g transform="translate(500 548)">
    <circle r="56" fill="#f5c542" stroke="#855200" stroke-width="3"/>
    <circle r="44" fill="none" stroke="#855200" stroke-width="1.5" stroke-dasharray="3 3"/>
    <text y="-6" text-anchor="middle" font-family="Archivo, Arial, sans-serif" font-weight="900" font-size="15" fill="#061530">ESB/99</text>
    <text y="14" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="10" fill="#061530">CERTIFIED</text>
  </g>
  <line x1="110" y1="580" x2="370" y2="580" stroke="#0a1f44" stroke-width="1.5"/>
  <text x="240" y="602" text-anchor="middle" font-family="Source Sans 3, Arial, sans-serif" font-size="15" fill="#273449">${esc(signers[0] || "Registrar")}</text>
  <line x1="630" y1="580" x2="890" y2="580" stroke="#0a1f44" stroke-width="1.5"/>
  <text x="760" y="602" text-anchor="middle" font-family="Source Sans 3, Arial, sans-serif" font-size="15" fill="#273449">${esc(signers[1] || "Office of the CAB Chair")}</text>
  <text x="500" y="650" text-anchor="middle" font-family="JetBrains Mono, monospace" font-weight="700" font-size="16" fill="#0a1f44">VERIFICATION ID: ${esc(cert.id)}</text>
</svg>`;
  }

  /* ------------------------------------------------------------------------
     §11 VIEWS — shell, onboarding, dashboard, catalog, course detail
     ------------------------------------------------------------------------ */
  const ui = { catalogQuery: "", catalogTrack: "all", catalogStatus: "all", showDoneDeadlines: true, lastQuizResult: null };

  function renderShell(route) {
    const sel = $("#lmsLearnerSelect");
    const learners = Object.values(state.learners).sort((a, b) => a.name.localeCompare(b.name));
    sel.innerHTML = learners.length
      ? learners.map((l) => `<option value="${esc(l.id)}"${l.id === state.activeLearnerId ? " selected" : ""}>${esc(l.name)}${l.org ? " — " + esc(l.org) : ""}</option>`).join("") + `<option value="__new">+ New learner profile…</option>`
      : `<option value="__new" selected>No profile — create one</option>`;
    $("#lmsAdminToggle").checked = !!state.adminMode;
    document.body.classList.toggle("lms-admin-on", !!state.adminMode);
    document.querySelectorAll("#lmsTabs a").forEach((a) => {
      const on = a.dataset.route === route;
      a.classList.toggle("active", on);
      if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    const l = activeLearner(state);
    const top = $("#lmsTopCbu");
    if (top) top.textContent = l ? `${cbuSummary(l).thisYear} / ${CBU_REQUIREMENT} CBUs FILED (${new Date(clock()).getUTCFullYear()})` : "NO LEARNER PROFILE ON FILE";
  }

  function head(title, sub, extra) {
    return `<div class="lms-view-head"><div><h1 id="lmsViewTitle" tabindex="-1">${title}</h1>${sub ? `<p>${sub}</p>` : ""}</div>${extra || ""}</div>`;
  }

  function profileForm(id, learner, submitLabel) {
    const v = learner || { name: "", org: "", role: "" };
    return `<form class="lms-form" data-form="${id}" novalidate>
      <div class="lms-form-grid">
        <div class="field-group"><label for="${id}-name">Full name (as printed on Form 88-B)</label><input id="${id}-name" name="name" required autocomplete="name" value="${esc(v.name)}" placeholder="e.g. Pirjo Mainframe-Virtanen" /></div>
        <div class="field-group"><label for="${id}-org">Organisation</label><input id="${id}-org" name="org" autocomplete="organization" value="${esc(v.org)}" placeholder="e.g. Global Conglomerate Oyj" /></div>
        <div class="field-group"><label for="${id}-role">Role</label>
          <input id="${id}-role" name="role" list="${id}-roles" value="${esc(v.role)}" placeholder="e.g. Principal Legacy Friction Architect" />
        </div>
      </div>
      <datalist id="${id}-roles"><option value="Principal Legacy Friction Architect"></option><option value="Junior EBCDIC Liaison"></option><option value="Head of 9-Track Tape Logistics"></option><option value="CAB Thursday Delegate"></option><option value="Fax Operations Officer"></option></datalist>
      <p class="lms-form-error" role="alert" hidden></p>
      <button class="btn btn-primary btn-sm" type="submit">${submitLabel}</button>
    </form>`;
  }

  function viewOnboarding() {
    const pending = Object.keys(labsFor(ANON)).length;
    return head("Register for LMS-1999™", "Before any learning may commence, the learner must exist. Complete the intake form below; it is stored only in this browser (no fax required, this once).") +
      `<section class="lms-card" aria-labelledby="obTitle"><h2 id="obTitle">Learner Intake (Form 88-L)</h2>
      ${pending ? `<p class="lms-note">${pending} Academy lab pass${pending > 1 ? "es" : ""} recorded before registration will be transferred to your new profile.</p>` : ""}
      ${profileForm("onboard", null, "File Form 88-L &amp; Create Profile")}</section>`;
  }

  function viewDashboard(l) {
    const cbu = cbuSummary(l);
    const enrolled = Object.keys(l.enrollments).map((id) => COURSE_BY_ID[id]).filter(Boolean);
    const active = enrolled.filter((c) => !isCompleted(l, c.id));
    const done = enrolled.filter((c) => isCompleted(l, c.id));
    const dl = deadlines(l).filter((d) => d.status !== "done").slice(0, 5);
    const labCount = Object.keys(labsFor(l.id)).filter((k) => LABS[k]).length;
    const cbuPct = Math.min(100, Math.round((cbu.thisYear / CBU_REQUIREMENT) * 100));
    const anns = state.announcements;
    return head(`Learner Dashboard — ${esc(l.name)}`, `${esc(l.role || "Role not on file")}${l.org ? " · " + esc(l.org) : ""}`, `<a class="btn btn-secondary btn-sm" href="#/profile">Edit profile</a>`) +
      `<div class="lms-stats">
        <div class="lms-stat"><span class="lms-stat-k">CBUs filed ${new Date(clock()).getUTCFullYear()}</span><strong>${cbu.thisYear} / ${CBU_REQUIREMENT}</strong>${progressBar(cbuPct, "Annual CBU requirement progress")}</div>
        <div class="lms-stat ${cbu.compliant ? "ok" : cbu.daysLeft <= 31 ? "warn" : ""}"><span class="lms-stat-k">Re-certification deadline</span><strong>${fmtDate(cbu.deadline)}</strong><span>${cbu.compliant ? "Compliant. The CAB is disappointed." : `${cbu.daysLeft} days left · ${cbu.remaining} CBUs short`}</span></div>
        <div class="lms-stat"><span class="lms-stat-k">Courses</span><strong>${active.length} active · ${done.length} done</strong><span>${COURSES.length} in catalogue</span></div>
        <div class="lms-stat"><span class="lms-stat-k">Academy labs (synced)</span><strong>${labCount} / 6 passed</strong><span><a href="/academy.html#lab-studio">Open Lab Studio</a></span></div>
      </div>
      ${anns.length ? `<section class="lms-card" aria-labelledby="annTitle"><h2 id="annTitle">Announcements from the Registrar</h2><ul class="lms-ann-list">${anns.map((a) => `<li class="lms-ann ${a.priority === "urgent" ? "urgent" : ""}"><div><strong>${a.priority === "urgent" ? "URGENT · " : ""}${esc(a.title)}</strong><span class="lms-meta">${fmtDateTime(a.at)}</span></div>${a.body ? `<p>${esc(a.body)}</p>` : ""}</li>`).join("")}</ul></section>` : ""}
      <div class="lms-two">
        <section class="lms-card" aria-labelledby="myCourses"><h2 id="myCourses">My enrolled courses</h2>
          ${active.length ? `<ul class="lms-course-rows">${active.map((c) => {
            const p = courseProgress(l, c);
            const r = l.resume[c.id];
            const href = r ? learnerRoute(c, r.mi, r.li) : learnerRoute(c, 0, c.modules[0].type === "lab" ? "lab" : 0);
            return `<li><div class="lms-row-main"><a href="#/course/${c.id}"><strong>${c.id}</strong> ${esc(c.title)}</a>${progressBar(p.pct, c.id + " progress")}<span class="lms-meta">${p.modulesDone}/${p.modulesTotal} modules${r ? " · last visited " + fmtDate(r.at) : ""}</span></div><a class="btn btn-primary btn-sm" href="${href}">${r ? "Resume" : "Start"}</a></li>`;
          }).join("")}</ul>` : `<p class="lms-empty">No active enrolments. <a href="#/catalog">Browse the catalogue</a> and enrol in something mandatory.</p>`}
          ${done.length ? `<h3>Completed</h3><ul class="lms-plain">${done.map((c) => `<li>${statusPill("completed")} <a href="#/course/${c.id}">${c.id} ${esc(c.title)}</a> · ${fmtDate(l.enrollments[c.id].completedAt)}</li>`).join("")}</ul>` : ""}
        </section>
        <section class="lms-card" aria-labelledby="dlTitle"><h2 id="dlTitle">Next deadlines</h2>
          <ul class="lms-plain">${dl.map((d) => `<li>${statusPill(d.status)} <span class="lms-mono">${fmtDate(d.due)}</span> — ${d.courseId ? `<a href="#/course/${d.courseId}">${esc(d.title)}</a>` : esc(d.title)}</li>`).join("")}</ul>
          <a class="mini-btn" href="#/deadlines">All deadlines →</a>
          <h2 class="lms-sub-h">Learning paths</h2>
          <ul class="lms-plain">${PATHS.map((p) => { const pp = pathProgress(l, p); return `<li><a href="#/paths">${esc(p.title)}</a>${progressBar(pp.pct, p.title + " progress")}</li>`; }).join("")}</ul>
        </section>
      </div>`;
  }

  function catalogCard(l, c) {
    const st = courseState(l, c);
    const pre = prereqStatus(l, c);
    const p = courseProgress(l, c);
    return `<article class="lms-course-card" aria-labelledby="cc-${c.id}">
      <div class="lms-cc-top"><span class="lms-mono">${c.id} · ${esc(TRACKS[c.track])} · ${esc(c.level)}</span>${statusPill(st)}</div>
      <h3 id="cc-${c.id}"><a href="#/course/${c.id}">${esc(c.title)}</a></h3>
      <p>${esc(c.summary)}</p>
      <dl class="lms-kv"><dt>Instructors</dt><dd>${c.instructors.map((s) => esc(trainer(s).name)).join(", ")}</dd>
      <dt>Modules</dt><dd>${c.modules.length} (${c.modules.filter((m) => m.type === "lab").length} lab) · ${courseCbus(c)} CBUs</dd>
      <dt>Prerequisites</dt><dd>${c.prereqs.length ? c.prereqs.map((pid) => `${isCompleted(l, pid) ? "✓" : "✗"} <a href="#/course/${pid}">${pid}</a>`).join(", ") : "None"}</dd>
      ${c.cert ? `<dt>Credential</dt><dd>${esc(c.cert.name)}</dd>` : ""}</dl>
      ${st === "enrolled" || st === "completed" ? progressBar(p.pct, c.id + " progress") : ""}
      <div class="lms-actions"><a class="mini-btn" href="#/course/${c.id}">Details</a>
      ${st === "available" ? `<button class="btn btn-primary btn-sm" type="button" data-action="enroll" data-course="${c.id}">Enrol</button>` : ""}
      ${st === "locked" ? `<button class="btn btn-secondary btn-sm" type="button" disabled aria-describedby="lock-${c.id}">Enrol</button><span id="lock-${c.id}" class="lms-meta">Requires ${pre.missing.join(", ")}</span>` : ""}
      ${st === "enrolled" ? `<a class="btn btn-primary btn-sm" href="#/course/${c.id}">Continue</a>` : ""}
      ${st === "completed" ? `<a class="btn btn-emerald btn-sm" href="#/certificates">Certificate</a>` : ""}</div>
    </article>`;
  }

  function filteredCourses(l) {
    const q = ui.catalogQuery.trim().toLowerCase();
    return COURSES.filter((c) => {
      if (ui.catalogTrack !== "all" && c.track !== ui.catalogTrack) return false;
      if (ui.catalogStatus !== "all" && courseState(l, c) !== ui.catalogStatus) return false;
      if (!q) return true;
      const hay = [c.id, c.title, c.summary, c.level, TRACKS[c.track], c.cert ? c.cert.name + " " + c.cert.sku : "", ...c.instructors.map((s) => trainer(s).name), ...c.modules.map((m) => m.title + " " + (m.lessons || []).map((x) => x.title).join(" "))].join(" ").toLowerCase();
      return q.split(/\s+/).every((w) => hay.includes(w));
    });
  }

  function catalogResults(l) {
    const list = filteredCourses(l);
    return `<p class="lms-meta" id="lmsCatalogCount">${list.length} of ${COURSES.length} courses shown</p>
      <div class="lms-course-grid">${list.map((c) => catalogCard(l, c)).join("") || `<p class="lms-empty">No courses match. Consider widening your search or filing Form 88-B to request a new course.</p>`}</div>`;
  }

  function viewCatalog(l) {
    const tracks = [["all", "All tracks"], ...Object.entries(TRACKS)];
    return head("Course Catalogue", `${COURSES.length} accredited courses · ${COURSES.reduce((s, c) => s + c.modules.reduce((t, m) => t + (m.type === "lab" ? 0 : m.cbus), 0), 0) + Object.keys(LABS).length * LAB_CBUS} unique CBUs available (each Academy lab counts once, even when shared by several courses).`) +
      `<div class="lms-card lms-filters" role="search">
        <div class="field-group"><label for="lmsSearch">Search courses, instructors, lessons</label><input id="lmsSearch" type="search" value="${esc(ui.catalogQuery)}" placeholder="e.g. EBCDIC, Wolfgang, OWL" /></div>
        <div class="field-group"><label for="lmsStatusFilter">Status</label><select id="lmsStatusFilter">${[["all", "Any status"], ["available", "Available"], ["enrolled", "Enrolled"], ["completed", "Completed"], ["locked", "Locked (prerequisites)"]].map(([v, t]) => `<option value="${v}"${ui.catalogStatus === v ? " selected" : ""}>${t}</option>`).join("")}</select></div>
        <div class="lms-chip-row" role="group" aria-label="Filter by track">${tracks.map(([v, t]) => `<button type="button" class="filter-btn${ui.catalogTrack === v ? " active" : ""}" aria-pressed="${ui.catalogTrack === v}" data-action="track" data-track="${v}">${esc(t)}</button>`).join("")}</div>
      </div>
      <div id="lmsCatalogResults" aria-live="polite">${catalogResults(l)}</div>`;
  }

  function viewCourse(l, c) {
    if (!c) return head("Course not found", "The requested course code is not in the registry. It may have been archived to 9-track tape.") + `<a class="btn btn-secondary btn-sm" href="#/catalog">Back to catalogue</a>`;
    const st = courseState(l, c);
    const pre = prereqStatus(l, c);
    const p = courseProgress(l, c);
    const e = l.enrollments[c.id];
    const r = l.resume[c.id];
    const paths = PATHS.filter((x) => x.courses.includes(c.id));
    const startHref = r ? learnerRoute(c, r.mi, r.li) : learnerRoute(c, 0, c.modules[0].type === "lab" ? "lab" : 0);
    return head(`${c.id}: ${esc(c.title)}`, esc(c.summary), statusPill(st)) +
      `<div class="lms-two">
      <section class="lms-card" aria-labelledby="syl"><h2 id="syl">Syllabus</h2>
        <ol class="lms-syllabus">${c.modules.map((m, mi) => {
          const ms = moduleStatus(l, c, mi);
          const label = m.type === "lab" ? `Hands-on lab · ${LAB_CBUS} CBUs (counted once)` : `${m.lessons.length} lesson${m.lessons.length > 1 ? "s" : ""} + graded quiz (pass ${Math.round(m.quiz.passMark * 100)}%, ${m.quiz.maxAttempts} attempts) · ${m.cbus} CBUs`;
          const link = e ? `<a href="${learnerRoute(c, mi, m.type === "lab" ? "lab" : 0)}">${esc(m.title)}</a>` : esc(m.title);
          return `<li><div><strong>${link}</strong> ${ms.done ? statusPill("done") : ""}</div><span class="lms-meta">${label}</span>
            ${m.type === "lessons" ? `<ul class="lms-plain lms-lesson-list">${m.lessons.map((ls, li) => `<li>${l.lessonsDone[lessonKey(c.id, mi, li)] ? "✓" : "○"} ${esc(ls.title)}${ls.video ? ' <span class="lms-vhs-tag">VHS LECTURE</span>' : ""}</li>`).join("")}<li>${ms.quizPassed ? "✓" : "○"} Module quiz${ms.attemptsUsed ? ` (best ${ms.best}%, ${ms.attemptsUsed}/${ms.attemptsAllowed} attempts)` : ""}</li></ul>` : ""}</li>`;
        }).join("")}</ol>
      </section>
      <aside class="lms-card" aria-labelledby="enr"><h2 id="enr">Enrolment</h2>
        ${e ? progressBar(p.pct, c.id + " progress") + `<p class="lms-meta">Enrolled ${fmtDate(e.enrolledAt)}${e.dueAt ? " · due " + fmtDate(e.dueAt) : ""}${e.completedAt ? " · completed " + fmtDate(e.completedAt) : ""}</p>` : ""}
        <h3>Prerequisites</h3>
        ${c.prereqs.length ? `<ul class="lms-plain">${c.prereqs.map((pid) => `<li>${isCompleted(l, pid) ? statusPill("done") : statusPill("locked")} <a href="#/course/${pid}">${pid} ${esc(COURSE_BY_ID[pid].title)}</a></li>`).join("")}</ul>` : `<p>None. Even Form 88-B is waived.</p>`}
        <div class="lms-actions">
          ${st === "available" ? `<button class="btn btn-primary btn-sm" type="button" data-action="enroll" data-course="${c.id}">Enrol in ${c.id}</button>` : ""}
          ${st === "locked" ? `<button class="btn btn-secondary btn-sm" type="button" disabled aria-describedby="lockmsg">Enrol in ${c.id}</button><p id="lockmsg" class="lms-note">Enrolment blocked (E-8801): complete ${pre.missing.join(", ")} first.</p>` : ""}
          ${st === "enrolled" ? `<a class="btn btn-primary btn-sm" href="${startHref}">${r ? "Resume where you left off" : "Start course"}</a><button class="mini-btn" type="button" data-action="unenroll" data-course="${c.id}">Unenrol</button>` : ""}
          ${st === "completed" ? `<a class="btn btn-emerald btn-sm" href="#/certificates">View certificate</a><a class="mini-btn" href="${learnerRoute(c, 0, c.modules[0].type === "lab" ? "lab" : 0)}">Review material</a>` : ""}
        </div>
        ${l.assignments[c.id] ? `<p class="lms-note">Assigned by your instructor · due ${fmtDate(l.assignments[c.id].dueAt)}</p>` : ""}
        <h3>Instructors</h3>
        <ul class="lms-trainers">${c.instructors.map((s) => { const t = trainer(s); return `<li>${t.photo ? `<img src="${esc(t.photo)}" alt="" width="48" height="48" loading="lazy" />` : ""}<div><a href="/consultant.html?id=${esc(s)}">${esc(t.name)}</a><span class="lms-meta">${esc(t.role)}${t.rate ? " · " + esc(t.rate) + "/day" : ""}</span></div></li>`; }).join("")}</ul>
        ${c.cert ? `<h3>Credential</h3><p>${esc(c.cert.name)}</p><a class="mini-btn" href="/marketplace.html?add=${esc(c.cert.sku)}#order-form">Order proctored exam voucher (${esc(c.cert.sku)})</a>` : ""}
        ${paths.length ? `<h3>Part of</h3><ul class="lms-plain">${paths.map((x) => `<li><a href="#/paths">${esc(x.title)}</a></li>`).join("")}</ul>` : ""}
      </aside></div>`;
  }

  /* ------------------------------------------------------------------------
     §12 VIEWS — course player (lessons, quiz, lab)
     ------------------------------------------------------------------------ */
  function playerOutline(l, c, mi, part) {
    return `<nav class="lms-outline" aria-label="${c.id} course outline"><h2>${c.id} outline</h2><ol>${c.modules.map((m, i) => {
      const ms = moduleStatus(l, c, i);
      const items = m.type === "lab"
        ? [[`lab`, `Lab ${m.labId}`, ms.done]]
        : m.lessons.map((ls, li) => [String(li), ls.title, !!l.lessonsDone[lessonKey(c.id, i, li)]]).concat([["quiz", "Module quiz", ms.quizPassed]]);
      return `<li><span class="lms-outline-mod">${ms.done ? "✓ " : ""}${esc(m.title)}</span><ul>${items.map(([p, t, d]) => {
        const cur = i === mi && String(part) === p;
        return `<li><a href="${learnerRoute(c, i, p)}"${cur ? ' aria-current="step" class="current"' : ""}><span aria-hidden="true">${d ? "✓" : "○"}</span> ${esc(t)}<span class="visually-hidden">${d ? " (complete)" : ""}</span></a></li>`;
      }).join("")}</ul></li>`;
    }).join("")}</ol></nav>`;
  }

  // Flat ordered list of player stops, for Previous / Next navigation.
  function stops(c) {
    const out = [];
    c.modules.forEach((m, mi) => {
      if (m.type === "lab") out.push([mi, "lab"]);
      else { m.lessons.forEach((_, li) => out.push([mi, String(li)])); out.push([mi, "quiz"]); }
    });
    return out;
  }
  function prevNext(c, mi, part) {
    const s = stops(c);
    const i = s.findIndex(([a, b]) => a === mi && b === String(part));
    const prev = i > 0 ? s[i - 1] : null;
    const next = i >= 0 && i < s.length - 1 ? s[i + 1] : null;
    return `<div class="lms-prevnext">${prev ? `<a class="mini-btn" href="${learnerRoute(c, prev[0], prev[1])}">← Previous</a>` : "<span></span>"}${next ? `<a class="mini-btn" href="${learnerRoute(c, next[0], next[1])}">Next →</a>` : `<a class="mini-btn" href="#/course/${c.id}">Course overview</a>`}</div>`;
  }

  function lessonBody(l, c, mi, li) {
    const m = c.modules[mi];
    const ls = m.lessons[li];
    const done = !!l.lessonsDone[lessonKey(c.id, mi, li)];
    const videoHtml = ls.video && ls.video.youtubeId
      ? `<div class="lms-vhs-box">
          <div class="lms-vhs-head">
            <span class="lms-vhs-led">LMS VHS LECTURE</span>
            <span>${esc(ls.video.label)}</span>
            <a class="lms-vhs-yt-link" href="https://www.youtube.com/watch?v=${encodeURIComponent(ls.video.youtubeId)}" target="_blank" rel="noopener noreferrer">YouTube ↗</a>
          </div>
          <div class="lms-vhs-stage">
            <iframe src="https://www.youtube-nocookie.com/embed/${encodeURIComponent(ls.video.youtubeId)}?rel=0&amp;modestbranding=1" title="${esc(ls.video.label)}" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share" referrerpolicy="strict-origin-when-cross-origin" allowfullscreen></iframe>
          </div>
        </div>`
      : "";
    return `<article class="lms-lesson" aria-labelledby="lmsViewTitle">
      <p class="lms-mono">MODULE ${mi + 1} · ${esc(m.title)} · LESSON ${li + 1} OF ${m.lessons.length}</p>
      <h1 id="lmsViewTitle" tabindex="-1">${esc(ls.title)}</h1>
      ${videoHtml}
      ${ls.body.map((para) => `<p>${rich(para)}</p>`).join("")}
      <div class="lms-actions"><button type="button" class="btn ${done ? "btn-secondary" : "btn-emerald"} btn-sm" data-action="lesson-done" data-course="${c.id}" data-mi="${mi}" data-li="${li}" data-done="${done ? 0 : 1}" aria-pressed="${done}">${done ? "✓ Completed — mark as not complete" : "Mark lesson complete"}</button></div>
    </article>`;
  }

  function quizBody(l, c, mi) {
    const m = c.modules[mi];
    const ms = moduleStatus(l, c, mi);
    const res = ui.lastQuizResult && ui.lastQuizResult.key === quizKey(c.id, mi) ? ui.lastQuizResult : null;
    const pending = state.requests.find((r) => r.learnerId === l.id && r.key === quizKey(c.id, mi) && r.status === "pending");
    const history = ms.attempts.length ? `<table class="lms-table"><caption>Score history</caption><thead><tr><th scope="col">#</th><th scope="col">Date</th><th scope="col">Score</th><th scope="col">Result</th></tr></thead><tbody>${ms.attempts.map((a, i) => `<tr><td>${i + 1}</td><td>${fmtDateTime(a.at)}</td><td>${a.score}/${a.total} (${a.pct}%)</td><td>${a.passed ? statusPill("done") : '<span class="lms-pill lms-pill-overdue">FAIL</span>'}</td></tr>`).join("")}</tbody></table>` : "";
    let bodyHtml;
    if (ms.lessonsDone < ms.lessonsTotal) {
      bodyHtml = `<p class="lms-note">Complete all ${ms.lessonsTotal} lessons in this module before attempting the quiz (${ms.lessonsDone}/${ms.lessonsTotal} done).</p>`;
    } else if (ms.quizPassed) {
      bodyHtml = `<p class="lms-note ok">Quiz passed with a best score of ${ms.best}%. ${m.cbus} CBUs have been filed to your ledger.</p>`;
    } else if (ms.quizLocked) {
      bodyHtml = `<p class="lms-note bad">All ${ms.attemptsAllowed} attempts used. The quiz is locked pending a Form 88-B Attempt Reinstatement Request, reviewed by your instructor.</p>
        ${pending ? `<p class="lms-meta">Form 88-B ${esc(pending.id)} filed ${fmtDateTime(pending.at)} · status: PENDING in intake tray.</p>` : `<button type="button" class="btn btn-gold btn-sm" data-action="file-88b" data-course="${c.id}" data-mi="${mi}">Fax Form 88-B (request +1 attempt)</button>`}`;
    } else {
      bodyHtml = `<form class="lms-quiz" data-form="quiz" novalidate data-course="${c.id}" data-mi="${mi}">
        ${m.quiz.questions.map((q, qi) => {
          const wrong = res && res.perQuestion && !res.perQuestion[qi];
          return `<fieldset class="lms-q${wrong ? " wrong" : res ? " right" : ""}"><legend>${qi + 1}. ${esc(q.q)}</legend>
          ${q.options.map((o, oi) => `<label class="lms-opt"><input type="radio" name="q${qi}" value="${oi}"${res && res.answers && res.answers[qi] === oi ? " checked" : ""} required /> <span>${esc(o)}</span></label>`).join("")}
          ${res ? `<p class="lms-q-feedback">${wrong ? "Incorrect. Reconsult the lesson." : "Correct."}</p>` : ""}</fieldset>`;
        }).join("")}
        <p class="lms-form-error" role="alert" hidden></p>
        <button class="btn btn-primary btn-sm" type="submit">Submit attempt ${ms.attemptsUsed + 1} of ${ms.attemptsAllowed}</button>
      </form>`;
    }
    return `<article class="lms-lesson" aria-labelledby="lmsViewTitle">
      <p class="lms-mono">MODULE ${mi + 1} · GRADED QUIZ · PASS MARK ${Math.round(m.quiz.passMark * 100)}% · ${ms.attemptsLeft} ATTEMPT${ms.attemptsLeft === 1 ? "" : "S"} LEFT</p>
      <h1 id="lmsViewTitle" tabindex="-1">${esc(m.title)}: Module Quiz</h1>
      <div id="lmsQuizResult" class="lms-quiz-result" role="status" aria-live="assertive">${res ? `<strong>${res.passed ? "PASSED" : "NOT PASSED"}</strong> — ${res.attempt.score}/${res.attempt.total} (${res.attempt.pct}%). ${res.passed ? `+${m.cbus} CBUs filed.` : `${res.attemptsLeft} attempt${res.attemptsLeft === 1 ? "" : "s"} remaining.`}${res.courseCompleted ? " Course complete — certificate issued." : ""}` : ""}</div>
      ${bodyHtml}${history}
    </article>`;
  }

  function labBody(l, c, mi) {
    const m = c.modules[mi];
    const at = labPassedAt(l.id, m.labId);
    return `<article class="lms-lesson" aria-labelledby="lmsViewTitle">
      <p class="lms-mono">MODULE ${mi + 1} · ACADEMY LAB · ${LAB_CBUS} CBUs (COUNTED ONCE ACROSS ALL COURSES)</p>
      <h1 id="lmsViewTitle" tabindex="-1">${esc(m.labId)}: ${esc(LABS[m.labId].title)}</h1>
      <p>This module is graded in the Middleware Academy Lab Studio, which runs the lab against your browser and, where available, the live <code>/cgi-bin/EsotericBridge.asmx</code> gateway. Passes are recorded against your active LMS profile (<strong>${esc(l.name)}</strong>) and synchronise back here automatically.</p>
      <p class="lms-note ${at ? "ok" : ""}" role="status">${at ? `Lab passed ${fmtDateTime(at)}. ${LAB_CBUS} CBUs filed.` : "Lab not yet passed."}</p>
      <div class="lms-actions"><a class="btn btn-gold btn-sm" href="/academy.html#${esc(m.labId)}">Open ${esc(m.labId)} in Lab Studio</a><button type="button" class="mini-btn" data-action="recheck-lab">Re-check lab status</button></div>
    </article>`;
  }

  function viewPlayer(l, c, mi, part) {
    if (!c) return viewCourse(l, null);
    if (!l.enrollments[c.id]) return viewCourse(l, c);
    mi = Math.min(Math.max(0, mi | 0), c.modules.length - 1);
    const m = c.modules[mi];
    if (m.type === "lab") part = "lab";
    else if (part !== "quiz") part = String(Math.min(Math.max(0, parseInt(part, 10) || 0), m.lessons.length - 1));
    setResume(state, l, c.id, mi, part);
    const p = courseProgress(l, c);
    const main = m.type === "lab" ? labBody(l, c, mi) : part === "quiz" ? quizBody(l, c, mi) : lessonBody(l, c, mi, Number(part));
    return `<p class="lms-crumbs"><a href="#/dashboard">Dashboard</a> / <a href="#/course/${c.id}">${c.id}</a> / ${esc(m.title)}</p>
      <div class="lms-player">${playerOutline(l, c, mi, part)}<div class="lms-player-main lms-card">${progressBar(p.pct, c.id + " course progress")}${main}${prevNext(c, mi, part)}</div></div>`;
  }

  /* ------------------------------------------------------------------------
     §13 VIEWS — paths, deadlines, transcript, certificates, profile
     ------------------------------------------------------------------------ */
  function viewPaths(l) {
    return head("Learning Paths", "Ordered course bundles. Each step unlocks only when the previous prerequisites are completed and countersigned.") +
      `<div class="lms-path-grid">${PATHS.map((p) => {
        const pp = pathProgress(l, p);
        const nextC = pp.next ? COURSE_BY_ID[pp.next] : null;
        const nextSt = nextC ? courseState(l, nextC) : null;
        return `<section class="lms-card" aria-labelledby="p-${p.id}"><h2 id="p-${p.id}">${esc(p.title)}</h2><p>${esc(p.summary)}</p>${progressBar(pp.pct, p.title + " progress")}
          <ol class="lms-path-steps">${p.courses.map((cid) => { const c = COURSE_BY_ID[cid]; const st = courseState(l, c); return `<li class="st-${st}">${statusPill(st)} <a href="#/course/${cid}">${cid} ${esc(c.title)}</a></li>`; }).join("")}</ol>
          <div class="lms-actions">${pp.complete ? `<span class="lms-note ok">Path complete. Your binder has been updated.</span>`
            : nextSt === "available" ? `<button class="btn btn-primary btn-sm" type="button" data-action="enroll" data-course="${nextC.id}">Enrol in next step: ${nextC.id}</button>`
            : nextSt === "enrolled" ? `<a class="btn btn-primary btn-sm" href="#/course/${nextC.id}">Continue ${nextC.id}</a>`
            : `<span class="lms-meta">Next step ${nextC.id} is locked until ${prereqStatus(l, nextC).missing.join(", ")} is completed.</span>`}</div></section>`;
      }).join("")}</div>`;
  }

  function viewDeadlines(l) {
    const now = clock();
    const items = deadlines(l, now).filter((d) => ui.showDoneDeadlines || d.status !== "done");
    const overdue = items.filter((d) => d.status === "overdue").length;
    const groups = [];
    items.forEach((d) => {
      const label = new Date(d.due).toLocaleDateString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
      if (!groups.length || groups[groups.length - 1].label !== label) groups.push({ label, items: [] });
      groups[groups.length - 1].items.push(d);
    });
    return head("Assignments &amp; Deadlines", `Module deadlines are computed from your enrolment date and each course's pace. ${overdue ? `<strong class="lms-bad">${overdue} item${overdue > 1 ? "s" : ""} overdue.</strong>` : "Nothing overdue. Suspicious."}`) +
      `<div class="lms-card"><label class="lms-check"><input type="checkbox" id="lmsShowDone"${ui.showDoneDeadlines ? " checked" : ""} /> Show completed items</label>
      ${groups.map((g) => `<h2 class="lms-month">${esc(g.label)}</h2><ul class="lms-cal">${g.items.map((d) => {
        const dt = new Date(d.due);
        return `<li class="lms-cal-item st-${d.status}"><div class="lms-cal-date" aria-hidden="true"><span>${dt.toLocaleDateString("en-GB", { weekday: "short", timeZone: "UTC" })}</span><strong>${dt.getUTCDate()}</strong></div>
          <div class="lms-cal-body"><span class="visually-hidden">${fmtDate(d.due)}: </span>${d.courseId ? `<a href="${d.kind === "module" ? learnerRoute(COURSE_BY_ID[d.courseId], d.mi, COURSE_BY_ID[d.courseId].modules[d.mi].type === "lab" ? "lab" : 0) : "#/course/" + d.courseId}">${esc(d.title)}</a>` : `<a href="/support.html#recertification">${esc(d.title)}</a>`}
          <span class="lms-meta">${d.kind === "recert" ? "Dec 31 23:59:59 GMT · credentials decay automatically" : d.kind === "assignment" ? "Instructor assignment" : d.kind === "course" ? "Course target date" : "Module deadline"}</span></div>${statusPill(d.status)}</li>`;
      }).join("")}</ul>`).join("") || `<p class="lms-empty">No deadlines. Enrol in a course to acquire some.</p>`}</div>`;
  }

  function viewTranscript(l) {
    const rows = transcriptRows(l);
    const ledger = cbuLedger(l);
    const cbu = cbuSummary(l);
    const enrolled = Object.entries(l.enrollments);
    return `<div class="lms-fax-header" aria-hidden="true">${esc(new Date(clock()).toISOString().slice(0, 16).replace("T", " "))}  FROM: LMS-1999 REGISTRAR +358 5 1999 0088  TO: ${esc((l.org || "LEARNER").toUpperCase())}  FORM 88-T  P.01/01</div>` +
      head("Gradebook &amp; Official Transcript", `${esc(l.name)}${l.org ? " · " + esc(l.org) : ""}${l.role ? " · " + esc(l.role) : ""} · Learner ID <span class="lms-mono">${esc(l.id)}</span>`,
        `<div class="lms-actions lms-no-print"><button class="btn btn-primary btn-sm" type="button" data-action="csv">Download CSV</button><button class="btn btn-secondary btn-sm" type="button" data-action="print-transcript">Print fax-ready transcript</button></div>`) +
      `<div class="lms-stats"><div class="lms-stat"><span class="lms-stat-k">CBUs this year</span><strong>${cbu.thisYear} / ${CBU_REQUIREMENT}</strong></div><div class="lms-stat"><span class="lms-stat-k">CBUs lifetime</span><strong>${cbu.total}</strong></div><div class="lms-stat"><span class="lms-stat-k">Certificates</span><strong>${l.certificates.length}</strong></div><div class="lms-stat"><span class="lms-stat-k">Re-cert status</span><strong>${cbu.compliant ? "COMPLIANT" : "DEFICIENT"}</strong></div></div>
      <section class="lms-card"><h2>Course record</h2>${enrolled.length ? `<div class="lms-table-wrap"><table class="lms-table"><thead><tr><th scope="col">Course</th><th scope="col">Enrolled</th><th scope="col">Progress</th><th scope="col">Completed</th><th scope="col">Certificate</th></tr></thead><tbody>${enrolled.map(([cid, e]) => { const c = COURSE_BY_ID[cid]; if (!c) return ""; const cert = l.certificates.find((x) => x.courseId === cid); return `<tr><td><strong>${cid}</strong> ${esc(c.title)}</td><td>${fmtDate(e.enrolledAt)}</td><td>${courseProgress(l, c).pct}%</td><td>${fmtDate(e.completedAt)}</td><td class="lms-mono">${cert ? esc(cert.id) : "—"}</td></tr>`; }).join("")}</tbody></table></div>` : `<p class="lms-empty">No enrolments on file.</p>`}</section>
      <section class="lms-card"><h2>CBU ledger</h2>${ledger.length ? `<div class="lms-table-wrap"><table class="lms-table"><thead><tr><th scope="col">Date</th><th scope="col">Source</th><th scope="col">CBUs</th></tr></thead><tbody>${ledger.map((r) => `<tr><td>${fmtDate(r.at)}</td><td>${esc(r.source)}</td><td>${r.cbus}</td></tr>`).join("")}</tbody><tfoot><tr><th scope="row" colspan="2">Total (lifetime)</th><td>${cbu.total}</td></tr></tfoot></table></div>` : `<p class="lms-empty">No CBUs filed. Pass a module quiz or an Academy lab.</p>`}</section>
      <section class="lms-card"><h2>All graded activity</h2>${rows.length ? `<div class="lms-table-wrap"><table class="lms-table"><thead><tr><th scope="col">Date (UTC)</th><th scope="col">Type</th><th scope="col">Course / Lab</th><th scope="col">Item</th><th scope="col">Attempt</th><th scope="col">Score</th><th scope="col">Result</th><th scope="col">CBUs</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${fmtDateTime(r.date)}</td><td>${r.type}</td><td>${esc(r.courseId)}</td><td>${esc(r.item)}</td><td>${r.attempt}</td><td class="lms-mono">${esc(r.score)}${r.type === "QUIZ" ? ` (${r.pct}%)` : ""}</td><td>${esc(r.result)}</td><td>${r.cbus}</td></tr>`).join("")}</tbody></table></div>` : `<p class="lms-empty">No graded activity yet.</p>`}</section>
      <p class="lms-fax-footer">Certified true copy. Transmit via Group 3, Fine resolution, ECM ON. Do not fax the cover sheet for the cover sheet.</p>`;
  }

  function viewCertificates(l, focusId) {
    const certs = l.certificates;
    const shown = focusId ? certs.filter((c) => c.id === focusId) : certs;
    return head("Certificates", "Issued automatically on course completion. Each carries a verification ID with a check character; verify any ID issued on this workstation below.") +
      `<section class="lms-card" aria-labelledby="verTitle"><h2 id="verTitle">Verify a certificate</h2>
        <form class="lms-form lms-inline-form" data-form="verify" novalidate><div class="field-group"><label for="lmsVerifyId">Verification ID</label><input id="lmsVerifyId" name="certId" class="lms-mono" placeholder="MYST-SOA-201-2026-XXXXXXXX" autocomplete="off" spellcheck="false" /></div><button class="btn btn-primary btn-sm" type="submit">Verify</button></form>
        <div id="lmsVerifyResult" class="lms-verify" role="status" aria-live="polite"></div></section>
      ${focusId && !shown.length ? `<p class="lms-note bad">Certificate ${esc(focusId)} is not held by the active learner.</p>` : ""}
      ${shown.length ? shown.map((ct) => `<section class="lms-card lms-cert" aria-label="Certificate ${esc(ct.id)}">${certSVG(ct)}
        <div class="lms-actions lms-no-print"><button class="btn btn-secondary btn-sm" type="button" data-action="print-cert" data-cert="${esc(ct.id)}">Print certificate</button><button class="mini-btn" type="button" data-action="svg-cert" data-cert="${esc(ct.id)}">Download SVG</button><button class="mini-btn" type="button" data-action="copy-cert" data-cert="${esc(ct.id)}">Copy verification ID</button>${focusId ? `<a class="mini-btn" href="#/certificates">All certificates</a>` : `<a class="mini-btn" href="#/certificates/${esc(ct.id)}">Open</a>`}</div></section>`).join("")
        : `<p class="lms-empty">No certificates yet. Complete every module of a course to receive one.</p>`}`;
  }

  function verifyResultHtml(res) {
    switch (res.status) {
      case "empty": return `<p class="lms-note">Enter a verification ID.</p>`;
      case "malformed": return `<p class="lms-note bad"><strong>INVALID FORMAT.</strong> Expected MYST-&lt;COURSE&gt;-&lt;YEAR&gt;-&lt;8 CHARS&gt;, e.g. MYST-ORI-100-2026-0K3J9QAX.</p>`;
      case "checksum": return `<p class="lms-note bad"><strong>CHECK CHARACTER MISMATCH.</strong> ${esc(res.id)} has been altered or mistyped. Suspected forgery has been noted in the canary copy.</p>`;
      case "unknown": return `<p class="lms-note warn"><strong>WELL-FORMED BUT NOT IN LOCAL REGISTRY.</strong> ${esc(res.id)} passes the check character but was not issued on this workstation. Fax the Kouvola Registrar for manual verification (5–7 fiscal Thursdays).</p>`;
      case "valid": return `<p class="lms-note ok"><strong>VALID CERTIFICATE.</strong> ${esc(res.id)} — awarded to <strong>${esc(res.cert.holder)}</strong>${res.cert.org ? " (" + esc(res.cert.org) + ")" : ""} for ${esc(res.cert.credential)} on ${fmtDate(res.cert.issuedAt)}.</p>`;
      default: return "";
    }
  }

  function viewProfile(l, isNew) {
    const learners = Object.values(state.learners);
    return head(isNew ? "New Learner Profile" : "Learner Profile", "Profiles live only in this browser. Multiple local learners may share a workstation, as is customary in the bunker.") +
      `<div class="lms-two">
        ${isNew ? "" : `<section class="lms-card" aria-labelledby="edTitle"><h2 id="edTitle">Edit ${esc(l.name)}</h2>${profileForm("edit", l, "Save profile")}</section>`}
        <section class="lms-card" aria-labelledby="nwTitle"><h2 id="nwTitle">Create another learner</h2>${profileForm("create", null, "Create &amp; switch to profile")}</section>
      </div>
      <section class="lms-card" aria-labelledby="swTitle"><h2 id="swTitle">Switch learner</h2><ul class="lms-plain">${learners.map((x) => `<li>${x.id === state.activeLearnerId ? '<span class="lms-pill lms-pill-enrolled">ACTIVE</span>' : `<button class="mini-btn" type="button" data-action="switch" data-learner="${esc(x.id)}">Switch</button>`} ${esc(x.name)}${x.org ? " — " + esc(x.org) : ""} <span class="lms-meta">${esc(x.role)}</span></li>`).join("")}</ul></section>`;
  }

  /* ------------------------------------------------------------------------
     §14 VIEW — instructor / admin console (local only)
     ------------------------------------------------------------------------ */
  function viewAdmin() {
    if (!state.adminMode) {
      return head("Instructor Console", "Restricted to holders of an Instructor Badge (laminated). Enable Instructor mode in the LMS toolbar to continue.") +
        `<div class="lms-card"><p>Instructor mode is a local convenience toggle; it grants no rights beyond this browser.</p><button class="btn btn-gold btn-sm" type="button" data-action="admin-on">Enable Instructor mode</button></div>`;
    }
    const learners = Object.values(state.learners);
    const pending = state.requests.filter((r) => r.status === "pending");
    const courseOpts = COURSES.map((c) => `<option value="${c.id}">${c.id} — ${esc(c.title)}</option>`).join("");
    const defaultDue = new Date(clock() + 14 * DAY).toISOString().slice(0, 10);
    return head("Instructor Console", `${learners.length} local learner${learners.length === 1 ? "" : "s"} · ${pending.length} Form 88-B request${pending.length === 1 ? "" : "s"} in the intake tray.`) +
      `<section class="lms-card" aria-labelledby="lrTitle"><h2 id="lrTitle">All local learners</h2>
      ${learners.length ? `<div class="lms-table-wrap"><table class="lms-table"><thead><tr><th scope="col">Learner</th><th scope="col">Organisation / role</th><th scope="col">Enrolled</th><th scope="col">Completed</th><th scope="col">CBUs (yr)</th><th scope="col">Certs</th><th scope="col">Last active</th><th scope="col">Actions</th></tr></thead><tbody>
      ${learners.map((x) => {
        const en = Object.keys(x.enrollments);
        const cbu = cbuSummary(x);
        return `<tr><th scope="row">${esc(x.name)}${x.id === state.activeLearnerId ? ' <span class="lms-pill lms-pill-enrolled">ACTIVE</span>' : ""}</th><td>${esc(x.org)}<br /><span class="lms-meta">${esc(x.role)}</span></td>
          <td>${en.length ? en.map((cid) => `${cid} (${COURSE_BY_ID[cid] ? courseProgress(x, COURSE_BY_ID[cid]).pct : 0}%)`).join("<br />") : "—"}</td>
          <td>${en.filter((cid) => isCompleted(x, cid)).length}</td><td>${cbu.thisYear} / ${CBU_REQUIREMENT}</td><td>${x.certificates.length}</td><td>${fmtDate(x.lastActive)}</td>
          <td class="lms-cell-actions">${x.id !== state.activeLearnerId ? `<button class="mini-btn" type="button" data-action="switch" data-learner="${esc(x.id)}">Switch to</button>` : ""}<button class="mini-btn" type="button" data-action="reset" data-learner="${esc(x.id)}">Reset progress</button><button class="mini-btn lms-danger" type="button" data-action="delete-learner" data-learner="${esc(x.id)}">Delete</button></td></tr>`;
      }).join("")}</tbody></table></div>` : `<p class="lms-empty">No learners registered.</p>`}</section>
      <div class="lms-two">
        <section class="lms-card" aria-labelledby="anTitle"><h2 id="anTitle">Post an announcement</h2>
          <form class="lms-form" data-form="announce" novalidate>
            <div class="field-group"><label for="annTitleIn">Title</label><input id="annTitleIn" name="title" required maxlength="120" /></div>
            <div class="field-group"><label for="annBodyIn">Message</label><textarea id="annBodyIn" name="body" rows="3" maxlength="1000"></textarea></div>
            <div class="field-group"><label for="annPrioIn">Priority</label><select id="annPrioIn" name="priority"><option value="routine">Routine (canary)</option><option value="urgent">Urgent (pink)</option></select></div>
            <p class="lms-form-error" role="alert" hidden></p>
            <button class="btn btn-primary btn-sm" type="submit">Publish to all learners</button>
          </form>
          ${state.announcements.length ? `<h3>Published</h3><ul class="lms-plain">${state.announcements.map((a) => `<li>${a.priority === "urgent" ? "<strong>URGENT</strong> · " : ""}${esc(a.title)} <span class="lms-meta">${fmtDate(a.at)}</span> <button class="mini-btn" type="button" data-action="del-ann" data-ann="${esc(a.id)}" aria-label="Delete announcement ${esc(a.title)}">Delete</button></li>`).join("")}</ul>` : ""}
        </section>
        <section class="lms-card" aria-labelledby="asTitle"><h2 id="asTitle">Assign a course with a deadline</h2>
          <form class="lms-form" data-form="assign" novalidate>
            <div class="field-group"><label for="asLearner">Learner</label><select id="asLearner" name="learner"><option value="__all">All local learners</option>${learners.map((x) => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("")}</select></div>
            <div class="field-group"><label for="asCourse">Course</label><select id="asCourse" name="course">${courseOpts}</select></div>
            <div class="field-group"><label for="asDue">Due date</label><input id="asDue" name="due" type="date" value="${defaultDue}" required /></div>
            <p class="lms-form-error" role="alert" hidden></p>
            <button class="btn btn-primary btn-sm" type="submit">Assign</button>
          </form>
          <h2 class="lms-sub-h">Form 88-B intake tray</h2>
          ${pending.length ? `<ul class="lms-plain">${pending.map((r) => { const x = state.learners[r.learnerId]; const c = COURSE_BY_ID[r.courseId]; return `<li><span class="lms-mono">${esc(r.id)}</span> · ${esc(x ? x.name : "?")} requests +1 attempt on ${esc(r.courseId)} · ${esc(c && c.modules[r.mi] ? c.modules[r.mi].title : "")} <span class="lms-meta">${fmtDateTime(r.at)}</span> <button class="mini-btn" type="button" data-action="approve" data-req="${esc(r.id)}">Approve</button><button class="mini-btn" type="button" data-action="deny" data-req="${esc(r.id)}">Deny</button></li>`; }).join("")}</ul>` : `<p class="lms-empty">Intake tray empty. The clerk is on lunch.</p>`}
        </section>
      </div>`;
  }

  /* ------------------------------------------------------------------------
     §15 ROUTER & RENDER
     ------------------------------------------------------------------------ */
  function parseRoute() {
    const h = location.hash || "";
    if (!h.startsWith("#/")) return null; // e.g. #main skip link: not a route
    const parts = h.slice(2).split("/").map((s) => decodeURIComponent(s));
    return { name: parts[0] || "dashboard", args: parts.slice(1) };
  }
  let currentRoute = { name: "dashboard", args: [] };

  function render(opts) {
    const o = Object.assign({ focus: true }, opts || {});
    const r = currentRoute;
    const l = activeLearner(state);
    const tabRoute = r.name === "learn" || r.name === "course" ? "catalog" : r.name;
    renderShell(tabRoute);
    let html;
    if (!l && r.name !== "admin") html = viewOnboarding();
    else {
      switch (r.name) {
        case "catalog": html = viewCatalog(l); break;
        case "course": html = viewCourse(l, COURSE_BY_ID[r.args[0]]); break;
        case "learn": html = viewPlayer(l, COURSE_BY_ID[r.args[0]], parseInt(r.args[1], 10) || 0, r.args[2] || "0"); break;
        case "paths": html = viewPaths(l); break;
        case "deadlines": html = viewDeadlines(l); break;
        case "transcript": html = viewTranscript(l); break;
        case "certificates": html = viewCertificates(l, r.args[0] ? normalizeCertId(r.args[0]) : null); break;
        case "profile": html = viewProfile(l, r.args[0] === "new"); break;
        case "admin": html = viewAdmin(); break;
        default: html = viewDashboard(l);
      }
    }
    const main = $("#lmsView");
    main.innerHTML = html;
    const titleEl = $("#lmsViewTitle");
    if (titleEl) document.title = `${titleEl.textContent.trim()} | LMS-1999™ | API MYSTIFIER™`;
    if (o.focus && titleEl) titleEl.focus({ preventScroll: false });
  }

  function onRoute() {
    const r = parseRoute();
    if (!r) return; // in-page anchor
    currentRoute = r;
    ui.lastQuizResult = null;
    render({ focus: true });
    if (r.name !== "learn") window.scrollTo(0, 0);
  }

  function refresh() {
    const l = activeLearner(state);
    if (l) syncAllCompletions(state, l).forEach((c) => toast(`Course completed. Certificate ${c.id} issued.`, "ok"));
    render({ focus: false });
  }

  /* ------------------------------------------------------------------------
     §16 EVENTS
     ------------------------------------------------------------------------ */
  function download(name, mime, text) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const slugify = (s) => String(s).toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "learner";

  function printMode(mode, certId) {
    const area = $("#lmsPrintArea");
    area.innerHTML = "";
    if (mode === "cert") {
      const l = activeLearner(state);
      const ct = l && l.certificates.find((c) => c.id === certId);
      if (!ct) return;
      area.innerHTML = certSVG(ct);
    }
    document.body.classList.add(mode === "cert" ? "lms-print-cert" : "lms-print-transcript");
    const cleanup = () => { document.body.classList.remove("lms-print-cert", "lms-print-transcript"); area.innerHTML = ""; window.removeEventListener("afterprint", cleanup); };
    window.addEventListener("afterprint", cleanup);
    window.print();
  }

  function formError(form, msg) {
    const el = form.querySelector(".lms-form-error");
    if (!el) return toast(msg, "bad");
    el.textContent = msg;
    el.hidden = !msg;
  }

  function handleAction(btn) {
    const a = btn.dataset.action;
    const l = activeLearner(state);
    switch (a) {
      case "enroll": {
        const res = enroll(state, l, btn.dataset.course);
        toast(res.ok ? `Enrolled in ${btn.dataset.course}. A Form 88-B has been filed on your behalf.` : res.error, res.ok ? "ok" : "bad");
        refresh();
        break;
      }
      case "unenroll": {
        if (!confirm(`Unenrol from ${btn.dataset.course}? Your lesson and quiz history is retained on the canary copy.`)) return;
        const res = unenroll(state, l, btn.dataset.course);
        toast(res.ok ? `Withdrawn from ${btn.dataset.course}.` : res.error, res.ok ? "" : "bad");
        refresh();
        break;
      }
      case "track":
        ui.catalogTrack = btn.dataset.track;
        render({ focus: false });
        $(`[data-action="track"][data-track="${ui.catalogTrack}"]`).focus();
        break;
      case "lesson-done": {
        const done = btn.dataset.done === "1";
        const cid = btn.dataset.course;
        const wasComplete = isCompleted(l, cid);
        setLessonDone(state, l, cid, Number(btn.dataset.mi), Number(btn.dataset.li), done);
        render({ focus: false });
        const again = $('[data-action="lesson-done"]');
        if (again) again.focus();
        const issued = !wasComplete && isCompleted(l, cid) ? l.certificates.find((c) => c.courseId === cid) : null;
        if (issued) toast(`Course completed. Certificate ${issued.id} issued.`, "ok");
        else announce(done ? "Lesson marked complete." : "Lesson marked not complete.");
        break;
      }
      case "file-88b": {
        const res = fileReinstatement(state, l, btn.dataset.course, Number(btn.dataset.mi));
        toast(res.ok ? `Form 88-B ${res.request.id} transmitted. Awaiting instructor review.` : res.error, res.ok ? "ok" : "bad");
        render({ focus: false });
        break;
      }
      case "recheck-lab":
        state = loadState();
        refresh();
        announce("Lab status re-checked.");
        break;
      case "csv":
        download(`transcript-${slugify(l.name)}-${new Date(clock()).toISOString().slice(0, 10)}.csv`, "text/csv;charset=utf-8", "﻿" + transcriptCSV(l));
        toast("Transcript CSV downloaded.", "ok");
        break;
      case "print-transcript": printMode("transcript"); break;
      case "print-cert": printMode("cert", btn.dataset.cert); break;
      case "svg-cert": {
        const ct = l.certificates.find((c) => c.id === btn.dataset.cert);
        if (ct) download(`${ct.id}.svg`, "image/svg+xml", certSVG(ct));
        break;
      }
      case "copy-cert":
        (navigator.clipboard ? navigator.clipboard.writeText(btn.dataset.cert) : Promise.reject()).then(() => toast("Verification ID copied.", "ok"), () => toast(btn.dataset.cert));
        break;
      case "switch":
        setActiveLearner(state, btn.dataset.learner);
        toast(`Switched to ${activeLearner(state).name}.`);
        refresh();
        break;
      case "reset": {
        const x = state.learners[btn.dataset.learner];
        if (!x || !confirm(`Reset ALL progress for ${x.name}? Enrolments, quiz attempts, certificates and Academy lab passes will be shredded.`)) return;
        resetLearner(state, x.id);
        toast(`Progress for ${x.name} reset.`);
        refresh();
        break;
      }
      case "delete-learner": {
        const x = state.learners[btn.dataset.learner];
        if (!x || !confirm(`Permanently delete learner ${x.name}?`)) return;
        deleteLearner(state, x.id);
        toast(`Learner ${x.name} deleted.`);
        refresh();
        break;
      }
      case "del-ann": deleteAnnouncement(state, btn.dataset.ann); toast("Announcement withdrawn."); refresh(); break;
      case "approve":
      case "deny": {
        const res = resolveRequest(state, btn.dataset.req, a === "approve");
        toast(res.ok ? `Form 88-B ${a === "approve" ? "approved (+1 attempt)" : "denied"}.` : res.error);
        refresh();
        break;
      }
      case "admin-on":
        state.adminMode = true;
        saveState(state);
        refresh();
        break;
      default:
    }
  }

  function handleSubmit(form) {
    const kind = form.dataset.form;
    const fd = new FormData(form);
    const l = activeLearner(state);
    if (kind === "onboard" || kind === "create" || kind === "edit") {
      const fields = { name: fd.get("name"), org: fd.get("org"), role: fd.get("role") };
      if (!String(fields.name || "").trim()) { formError(form, "Full name is required. Anonymous learning is not billable."); form.querySelector("[name=name]").focus(); return; }
      if (kind === "edit") { updateLearner(state, l.id, fields); toast("Profile saved.", "ok"); refresh(); return; }
      const nl = createLearner(state, fields);
      syncAllCompletions(state, nl);
      toast(`Profile created for ${nl.name}. Welcome to LMS-1999™.`, "ok");
      if (location.hash === "#/dashboard") render(); else location.hash = "#/dashboard";
      return;
    }
    if (kind === "quiz") {
      const course = COURSE_BY_ID[form.dataset.course];
      const mi = Number(form.dataset.mi);
      const qs = course.modules[mi].quiz.questions;
      const answers = qs.map((_, qi) => { const v = fd.get("q" + qi); return v == null ? null : Number(v); });
      const firstBlank = answers.findIndex((v) => v == null);
      if (firstBlank >= 0) { formError(form, `Question ${firstBlank + 1} is unanswered. Blank answers are reported to the CAB as abstentions.`); form.querySelector(`[name=q${firstBlank}]`).focus(); return; }
      const res = submitQuiz(state, l, course.id, mi, answers);
      if (!res.ok) { formError(form, res.error); return; }
      ui.lastQuizResult = Object.assign({ key: quizKey(course.id, mi), answers }, res);
      render({ focus: false });
      const box = $("#lmsQuizResult");
      if (box) { box.setAttribute("tabindex", "-1"); box.focus(); }
      if (res.courseCompleted) toast(`Course completed. Certificate ${res.courseCompleted.id} issued.`, "ok");
      return;
    }
    if (kind === "verify") {
      const res = verifyCertificate(state, fd.get("certId"));
      $("#lmsVerifyResult").innerHTML = verifyResultHtml(res);
      return;
    }
    if (kind === "announce") {
      const res = addAnnouncement(state, { title: fd.get("title"), body: fd.get("body"), priority: fd.get("priority") });
      if (!res.ok) { formError(form, res.error); return; }
      toast("Announcement published to all local learners.", "ok");
      refresh();
      return;
    }
    if (kind === "assign") {
      const who = fd.get("learner");
      const ids = who === "__all" ? Object.keys(state.learners) : [who];
      if (!ids.length) { formError(form, "No learners to assign."); return; }
      const due = String(fd.get("due") || "") + "T23:59:59Z";
      for (const id of ids) {
        const res = assignCourse(state, id, fd.get("course"), due);
        if (!res.ok) { formError(form, res.error); return; }
      }
      toast(`${fd.get("course")} assigned to ${ids.length} learner${ids.length > 1 ? "s" : ""}.`, "ok");
      refresh();
    }
  }

  function boot() {
    syncAcademyActive(state);
    const view = $("#lmsView");
    view.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-action]");
      if (btn && !btn.disabled) handleAction(btn);
    });
    document.addEventListener("submit", (e) => {
      const form = e.target.closest("form[data-form]");
      if (!form) return;
      e.preventDefault();
      handleSubmit(form);
    });
    view.addEventListener("input", (e) => {
      if (e.target.id === "lmsSearch") {
        ui.catalogQuery = e.target.value;
        const l = activeLearner(state);
        $("#lmsCatalogResults").innerHTML = catalogResults(l);
      }
    });
    view.addEventListener("change", (e) => {
      if (e.target.id === "lmsStatusFilter") { ui.catalogStatus = e.target.value; $("#lmsCatalogResults").innerHTML = catalogResults(activeLearner(state)); }
      if (e.target.id === "lmsShowDone") { ui.showDoneDeadlines = e.target.checked; render({ focus: false }); $("#lmsShowDone").focus(); }
    });
    $("#lmsLearnerSelect").addEventListener("change", (e) => {
      const v = e.target.value;
      if (v === "__new") { location.hash = activeLearner(state) ? "#/profile/new" : "#/dashboard"; renderShell(currentRoute.name); return; }
      setActiveLearner(state, v);
      toast(`Switched to ${activeLearner(state).name}.`);
      refresh();
    });
    $("#lmsAdminToggle").addEventListener("change", (e) => {
      state.adminMode = e.target.checked;
      saveState(state);
      announce(state.adminMode ? "Instructor mode enabled." : "Instructor mode disabled.");
      refresh();
    });
    window.addEventListener("hashchange", onRoute);
    // Returning from the Academy via Back restores this page from bfcache: re-read storage.
    window.addEventListener("pageshow", (e) => {
      if (!e.persisted) return;
      state = loadState();
      refresh();
    });
    window.addEventListener("storage", (e) => {
      if (e.key !== LMS_KEY && e.key !== ACADEMY_KEY && e.key !== null) return;
      state = loadState();
      refresh();
    });
    const r = parseRoute();
    if (r) currentRoute = r;
    else if (!location.hash) history.replaceState(null, "", "#/dashboard");
    const l = activeLearner(state);
    if (l) syncAllCompletions(state, l);
    render({ focus: false });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})(typeof window !== "undefined" ? window : globalThis);
