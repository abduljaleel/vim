# VIM Website

A static landing page for the Vulnerability Inheritance Map project.

## Stack

- Plain HTML, CSS and JavaScript: `index.html`, `styles.css`, `script.js`. No build step.
- Schibsted Grotesk, self-hosted in `fonts/` (SIL Open Font License). No third-party requests.

The file names, distances and code in the opening picture come from running
`vim-cli query` and `vim-cli similarity` on `examples/mythos/corpus`. If those
samples or the hashing change, run them again and update `files` in `script.js`.

## Local preview

```bash
# Any static file server works
python3 -m http.server --directory website 8000
# then open http://localhost:8000
```

## Deployment: GitHub Pages

Two deployment options — pick one:

### Option A — Publish from `/website` on `main` (simplest)

1. Settings → Pages → Build from branch
2. Branch: `main` · Folder: `/website`
3. Save. Site publishes at `https://abduljaleel.github.io/vim/`

### Option B — Publish from a dedicated `gh-pages` branch

```bash
git worktree add /tmp/vim-ghpages gh-pages
cp -R website/. /tmp/vim-ghpages/
cd /tmp/vim-ghpages
git add -A && git commit -m "Publish landing page"
git push origin gh-pages
```

Then configure Settings → Pages → Build from branch `gh-pages` root.

## Custom domain (future)

When `vim-project.org` is registered:

1. Add a `CNAME` file in this directory containing the domain
2. Configure DNS: `CNAME` record pointing to `abduljaleel.github.io`
3. Enable HTTPS in Settings → Pages

## Production hardening (after sandbox acceptance)

Before claiming OpenSSF Sandbox status:

- Add a Subresource Integrity (SRI) hash to any remaining external scripts
- Add `Content-Security-Policy` header once served from a platform that supports it
