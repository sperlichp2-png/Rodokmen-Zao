# Naše rodina – rodokmen

Rodinná webová aplikace: strom předků a potomků, příběhy, vzpomínky, profilové fotky a rodinné vzkazy.
Každý žijící člen rodiny se přihlašuje svým osobním QR kódem, počítač se přihlásí naskenováním kódu telefonem.

- Adresa: https://sperlichp2-png.github.io/Rodokmen-Zao/
- Kód aplikace je veřejný, **osobní údaje rodiny v repozitáři nejsou** – jsou v databázi Supabase,
  kam se dostane jen přihlášený člen rodiny.
- `supabase/schema.sql` – tabulky a funkce databáze (spouští se v Supabase → SQL Editor).
- Počáteční data rodiny se do databáze nahrávají zvlášť a do repozitáře nepatří.

Knihovna pro QR kódy: qrcode-generator (Kazuhiko Arase, licence MIT).
