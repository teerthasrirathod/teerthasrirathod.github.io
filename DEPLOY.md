# Deploying teerthasrirathod.github.io (v2)

## 1. Payment Link (Already Wired)
Both `index.html` and `solve/index.html` are wired to `https://topmate.io/teertha_sri_rathod/`.

## 2. Copy Into Your Local Repo & Push
```bash
# Inside your local clone of teerthasrirathod/teerthasrirathod.github.io:
cp -r path/to/unzipped-site/* .
git status
git add .
git commit -m "v2: two-pillar architecture, full work ledger, viplava tara handwritten edition, solve intake"
git push origin main
```
GitHub Pages serves the updated site within ~30–60 seconds.

## 3. Publishing Future Essays (LinkedIn / X Source of Truth)
1. Copy `writing/_template.html` to `writing/<slug>/index.html`.
2. Fill in title, Open Graph description, and essay paragraphs.
3. Add a card to `writing/index.html` and `index.html`, then `git push`.
4. Paste `https://teerthasrirathod.github.io/writing/<slug>/` on LinkedIn and X.

## 4. Publishing Future Handwritten Telugu Stories
```bash
python3 scripts/extract_ink.py my_story_scan.pdf viplavatara/my-story/ink/
```
Copy `viplavatara/padava/index.html` as a template and update the image paths + typed text.
