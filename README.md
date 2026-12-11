# Vidyashilp CTF

A beginner capture-the-flag site with 8 levels. It's a static site with no server, so it runs on GitHub Pages for free.

## Publish on GitHub Pages
1. Create a new **public** repository on GitHub (e.g. `cyber-ctf`).
2. Upload **everything in this folder** to the repository root (including `.nojekyll`, `robots.txt` and the `staff-only-vault` folder).
3. Go to **Settings → Pages**, set *Source* to **Deploy from a branch**, branch **main**, folder **/ (root)**, and save.
4. After a minute the site is live at `https://<your-username>.github.io/cyber-ctf/`. Share that link with students.

## Test it locally first (optional)
Run `python3 -m http.server 8000` in this folder and open `http://localhost:8000`.

## How scoring works
- Flags are checked in the browser against SHA-256 hashes in `app.js`, so the answers aren't stored in the checker.
- Progress is saved in each student's browser (localStorage).
- Once students type their name, the home page shows a **proof code**. Check it on `verify.html` (not linked from the menu).

## Collect results (optional, no server/DB needed)
To find out who actually finished without running a backend, have students submit their name + proof code through a Google Form:
1. Create a Google Form with two **short answer** questions, e.g. "Name" and "Proof code".
2. Open the form, click the **⋮** menu → **Get pre-filled link**, fill in dummy values, click **Get link**, and copy it. It looks like:
   `https://docs.google.com/forms/d/e/XXXX/viewform?usp=pp_url&entry.111111111=dummy&entry.222222222=dummy`
3. In `app.js`, set `CTF.form`:
   - `url`: the part before the `?` (ending in `/viewform`)
   - `nameField` / `codeField`: the matching `entry.NNNNNNN` strings, matched to which question they belong to
4. Reload the site. A **"Submit to teacher →"** button now appears under the proof code, pre-filled with the student's name and code, opening the form in a new tab for them to hit Submit.
5. Responses land in the Form's **Responses** tab (or link it to a Google Sheet). Cross-check each code against `verify.html` if you want to confirm it wasn't tampered with.

Leave `CTF.form.url` empty to hide the button entirely (default).

## Notes
- Keep the answer key **out of this repo** — see `ANSWER-KEY.md` (gitignored, stays local only). Anything in a public repo can be read by students, including this README on the repo's GitHub page.
- Test on one school device first: if devices block developer tools (F12), some levels won't be solvable on them (see `ANSWER-KEY.md` for which).
