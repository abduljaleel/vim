# VIM Website

A static landing page for the Vulnerability Inheritance Map project.

## Stack

- Plain HTML5
- Tailwind CSS 3, prebuilt to `tailwind.css` and committed
- Google Fonts: Inter + JetBrains Mono
- No build step at deploy time

## Rebuilding the CSS

Run this after adding or changing Tailwind classes in `index.html`, and commit the result:

```bash
npx tailwindcss@3.4.17 -c website/tailwind.config.js -i website/tailwind.input.css -o website/tailwind.css --minify
```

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
cp website/index.html website/tailwind.css /tmp/vim-ghpages/
cd /tmp/vim-ghpages
git add index.html tailwind.css && git commit -m "Publish landing page"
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

- Self-host the Google Fonts (woff2 files) to remove the `fonts.googleapis.com` connection
- Add a Subresource Integrity (SRI) hash to any remaining external scripts
- Add `Content-Security-Policy` header once served from a platform that supports it
