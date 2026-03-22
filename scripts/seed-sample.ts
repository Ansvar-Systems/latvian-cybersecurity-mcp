/**
 * Seed the CERT.LV database with sample guidance documents, advisories, and
 * frameworks for testing.
 *
 * Usage:
 *   npx tsx scripts/seed-sample.ts
 *   npx tsx scripts/seed-sample.ts --force
 */

import Database from "better-sqlite3";
import { existsSync, mkdirSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";
import { SCHEMA_SQL } from "../src/db.js";

const DB_PATH = process.env["CERT_LV_DB_PATH"] ?? "data/cert-lv.db";
const force = process.argv.includes("--force");

const dir = dirname(DB_PATH);
if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
if (force && existsSync(DB_PATH)) { unlinkSync(DB_PATH); console.log(`Deleted existing database at ${DB_PATH}`); }

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(SCHEMA_SQL);
console.log(`Database initialised at ${DB_PATH}`);

const frameworks = [
  { id: "cert-lv", name: "CERT.LV Vadlīnijas un ieteikumi", name_en: "CERT.LV Guidelines and Recommendations", description: "CERT.LV oficiālās vadlīnijas un tehniskie ieteikumi informācijas sistēmu aizsardzībai, incidentu pārvaldībai un kiberdrošībai Latvijā.", document_count: 19 },
  { id: "nis2", name: "NIS2 — Nacionālā ieviešana", name_en: "NIS2 — National Implementation", description: "Direktīvas (ES) 2022/2555 (NIS2) ieviešanas materiāli Latvijā, tostarp risku pārvaldības prasības un incidentu ziņošanas pienākumi.", document_count: 8 },
];

const ins = db.prepare("INSERT OR IGNORE INTO frameworks (id, name, name_en, description, document_count) VALUES (?, ?, ?, ?, ?)");
for (const f of frameworks) ins.run(f.id, f.name, f.name_en, f.description, f.document_count);
console.log(`Inserted ${frameworks.length} frameworks`);

const guidance = [
  { reference: "CERT-LV-G-2023-001", title: "Kiberdrošības incidentu pārvaldības vadlīnijas", title_en: "Cybersecurity Incident Management Guidelines", date: "2023-03-22", type: "guideline", series: "CERT.LV", summary: "Vadlīnijas apraksta kiberdrošības incidentu identificēšanas, klasificēšanas, reaģēšanas un ziņošanas procedūras.", full_text: "CERT.LV publicē šīs vadlīnijas incidentu pārvaldībai saskaņā ar Informācijas tehnoloģiju drošības likumu un NIS2 direktīvu. Incidenti klasificējas pēc smaguma pakāpes no 1 (zems) līdz 4 (kritisks). Būtisko pakalpojumu operatoriem ir pienākums ziņot par nozīmīgiem incidentiem CERT.LV 24 stundu laikā (agrīns brīdinājums) un 72 stundu laikā (pilns ziņojums). CERT.LV koordinē reaģēšanu uz plašiem incidentiem ar nacionālajām iestādēm un starptautiskajām CERT organizācijām.", topics: JSON.stringify(["incident_response", "reporting", "NIS2"]), status: "current" },
  { reference: "CERT-LV-G-2023-004", title: "Tehniskie drošības pasākumi mākoņpakalpojumu izmantošanai", title_en: "Technical Security Measures for Cloud Service Use", date: "2023-09-12", type: "guideline", series: "CERT.LV", summary: "Vadlīnijas valsts iestādēm un kritiskās infrastruktūras operatoriem drošai mākoņpakalpojumu izmantošanai.", full_text: "CERT.LV publicē vadlīnijas mākoņpakalpojumu drošai izmantošanai. Prasības: mākoņpakalpojumu sniedzēja drošības novērtēšana pirms līguma noslēgšanas; datu klasifikācija un šifrēšana tranzītā un atpūtā; piekļuves kontrole ar daudzfaktoru autentifikāciju; regulāra drošības konfigurācijas pārbaude; mākoņpakalpojumu darbības žurnālu uzraudzība. Valsts iestādes nedrīkst glabāt klasificētu informāciju publiskajos mākoņpakalpojumos bez papildu drošības pasākumiem.", topics: JSON.stringify(["cloud_security", "encryption", "access_control"]), status: "current" },
  { reference: "CERT-LV-G-2022-006", title: "Kritiskās informācijas infrastruktūras aizsardzības vadlīnijas", title_en: "Critical Information Infrastructure Protection Guidelines", date: "2022-11-30", type: "guideline", series: "CERT.LV", summary: "Vadlīnijas kritiskās informācijas infrastruktūras identificēšanai un aizsardzībai enerģētikas, transporta un finanšu sektoros.", full_text: "CERT.LV publicē vadlīnijas kritiskās informācijas infrastruktūras aizsardzībai. Minimālās prasības: aktuāls IT aktīvu reģistrs; ikgadējs risku novērtējums; OT tīklu fiziska vai loģiska atdalīšana no korporatīvajiem tīkliem; ikdienas kritisko datu dublēšana ar kopiju ārpus galvenās atrašanās vietas; testēts darbības nepārtrauktības plāns ar RTO ne vairāk kā 24 stundas kritiskajām sistēmām.", topics: JSON.stringify(["critical_infrastructure", "risk_management", "OT_security"]), status: "current" },
  { reference: "CERT-LV-G-2024-002", title: "NIS2 prasību ieviešanas ceļvedis Latvijā", title_en: "NIS2 Requirements Implementation Guide for Latvia", date: "2024-01-30", type: "guideline", series: "NIS2", summary: "Praktiskais ceļvedis būtisko un svarīgo pakalpojumu operatoriem Latvijā NIS2 direktīvas prasību ieviešanai.", full_text: "CERT.LV publicē NIS2 direktīvas ieviešanas ceļvedi. Operatoriem jāreģistrējas līdz 2025. gada februārim. Pienākumi: risku pārvaldība, tostarp informācijas drošības politikas, aktīvu pārvaldība un piekļuves kontrole; piegādes ķēdes drošības risku novērtēšana; agrīns brīdinājums 24 stundu laikā, pilns ziņojums 72 stundu laikā. Sankcijas par pārkāpumiem: līdz 10 000 000 eiro vai 2% no gada apgrozījuma būtisko pakalpojumu operatoriem.", topics: JSON.stringify(["NIS2", "risk_management", "incident_reporting"]), status: "current" },
  { reference: "CERT-LV-G-2023-007", title: "Kiberdrošības apmācību vadlīnijas organizācijām", title_en: "Cybersecurity Training Guidelines for Organizations", date: "2023-12-05", type: "guideline", series: "CERT.LV", summary: "Vadlīnijas efektīvu kiberdrošības apmācību programmu izstrādei un ieviešanai organizācijās.", full_text: "CERT.LV publicē vadlīnijas kiberdrošības apmācībām. Organizācijām jānodrošina regulāras apmācības visiem darbiniekiem, īpašu uzmanību pievēršot: pikšķerēšanas uzbrukumu atpazīšanai; drošas paroles pārvaldības praksei; incidentu ziņošanas procedūrām; drošai attālās darba vides izmantošanai. Augsta riska lomas (IT administratori, vadītāji) ir jāapmāca biežāk ar specializētu saturu.", topics: JSON.stringify(["security_awareness", "training", "phishing"]), status: "current" },
];

const ig = db.prepare("INSERT OR IGNORE INTO guidance (reference, title, title_en, date, type, series, summary, full_text, topics, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
db.transaction(() => { for (const g of guidance) ig.run(g.reference, g.title, g.title_en, g.date, g.type, g.series, g.summary, g.full_text, g.topics, g.status); })();
console.log(`Inserted ${guidance.length} guidance documents`);

const advisories = [
  { reference: "CERT-LV-A-2024-001", title: "Kritiska ievainojamība JetBrains TeamCity — aktīva izmantošana", date: "2024-03-04", severity: "critical", affected_products: JSON.stringify(["JetBrains TeamCity 2023.11.x", "JetBrains TeamCity 2023.05.x"]), summary: "CERT.LV brīdina par aktīvi izmantotu kritisko ievainojamību CVE-2024-27198 JetBrains TeamCity, kas ļauj autentifikāciju apiet.", full_text: "CERT.LV reģistrējis aktīvu CVE-2024-27198 ievainojamības izmantošanu JetBrains TeamCity CI/CD platformā. Ievainojamība ļauj neautentificētam uzbrucējam pilnībā apiet autentifikāciju un iegūt administratora piekļuvi. Ieteikumi: nekavējoties atjauniniet TeamCity uz pataisītu versiju; pārbaudiet sistēmu žurnālus uz kompromitēšanas pazīmēm; pārskatiet lietotāju kontu sarakstu un noņemiet aizdomīgus kontus.", cve_references: JSON.stringify(["CVE-2024-27198"]) },
  { reference: "CERT-LV-A-2024-004", title: "Palielināta izspiedējvīrusa aktivitāte pret Latvijas organizācijām", date: "2024-04-22", severity: "high", affected_products: JSON.stringify(["Windows Server", "VMware ESXi", "Backup systems"]), summary: "CERT.LV reģistrē palielinātu izspiedējvīrusa kampaņu aktivitāti pret Latvijas uzņēmumiem un valsts iestādēm.", full_text: "CERT.LV saņem ziņojumus par vairākiem izspiedējvīrusa incidentiem Latvijā. Uzbrucēji izmanto pikšķerēšanas e-pastus un ievainojamības VPN produktos. Ieteikumi: nekavējoties atspējojiet vai aizsargājiet ar VPN RDP pakalpojumus; aktivizējiet MFA visām administratora piekļuvēm; pārbaudiet un atjauniniet rezerves kopijas. Incidenta gadījumā — nemaksājiet izpirkumu un sazināties ar CERT.LV.", cve_references: JSON.stringify([]) },
  { reference: "CERT-LV-A-2023-011", title: "Ievainojamību kritiskā kopa Cisco IOS XE", date: "2023-10-16", severity: "critical", affected_products: JSON.stringify(["Cisco IOS XE (web UI enabled)"]), summary: "CERT.LV izdod steidzamu brīdinājumu par Cisco IOS XE nulles dienas ievainojamībām CVE-2023-20198 un CVE-2023-20273.", full_text: "CERT.LV brīdina par aktīvu nulles dienas ievainojamību izmantošanu Cisco IOS XE tīkla iekārtās. CVE-2023-20198 ļauj neautentificētam uzbrucējam izveidot vietējo kontu ar pilnām administratora tiesībām. CVE-2023-20273 izmanto pēc sākotnējas piekļuves iegūšanas. Ieteikumi: nekavējoties atspējojiet HTTP/HTTPS serveri uz visām IOS XE iekārtām; pārbaudiet konfigurāciju uz aizdomīgiem kontiem; uzraugiet tīkla trafiku.", cve_references: JSON.stringify(["CVE-2023-20198", "CVE-2023-20273"]) },
];

const ia = db.prepare("INSERT OR IGNORE INTO advisories (reference, title, date, severity, affected_products, summary, full_text, cve_references) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
db.transaction(() => { for (const a of advisories) ia.run(a.reference, a.title, a.date, a.severity, a.affected_products, a.summary, a.full_text, a.cve_references); })();
console.log(`Inserted ${advisories.length} advisories`);

const gCount = (db.prepare("SELECT count(*) as cnt FROM guidance").get() as { cnt: number }).cnt;
const aCount = (db.prepare("SELECT count(*) as cnt FROM advisories").get() as { cnt: number }).cnt;
const fCount = (db.prepare("SELECT count(*) as cnt FROM frameworks").get() as { cnt: number }).cnt;
console.log(`\nDatabase summary:\n  Frameworks: ${fCount}\n  Guidance:   ${gCount}\n  Advisories: ${aCount}\n\nDone. Database ready at ${DB_PATH}`);
db.close();
