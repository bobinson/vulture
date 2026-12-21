package report

// htmlCSS is the page's one style sheet (feature 0113): the product theme
// (cream background, white cards, blue accent), a dark palette, print,
// reduced motion and a visible focus ring. Every text colour meets WCAG AA
// (4.5:1) on its background in both palettes. A severity class (c, h, m, l,
// i, u) and a verdict class (v-ok, v-blocked, v-error, v-status) set --s
// (text and border) and --t (tint) from the same palette; a badge is word,
// colour and border, so it reads in forced colours and in black and white.
// Sizes are rem, so zoom scales the whole page; --mono is the one monospace
// font list. Print shows every <details> through ::details-content; where a
// browser lacks it, an empty .pt line prints a finding's technical details
// from its data-t (check id) and data-b (engines) attributes instead (it is never shown on screen, and its
// text is not in the page's text).
const htmlCSS = `
:root{--bg:#f6f5f0;--card:#fff;--fg:#1f2328;--mu:#5b616b;--ln:#e2e0d7;--ac:#1d4ed8;--ring:#2563eb;--code:#f4f3ee;
--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
--c:#a01136;--ct:#fff1f3;--h:#b42318;--ht:#fef3f2;--m:#8a4300;--mt:#fff7e6;--l:#1d4ed8;--lt:#eef4ff;--i:#4b5563;--it:#f3f4f6;--ok:#13703a;--okt:#ecfaf0}
@media screen and (prefers-color-scheme:dark){:root{--bg:#141517;--card:#1d1f23;--fg:#e8e6e1;--mu:#a7adb6;--ln:#34373d;--ac:#8db4ff;--ring:#8db4ff;--code:#26292e;
--c:#ff9fb4;--ct:#3a0f1c;--h:#ffa198;--ht:#3b1512;--m:#f2c063;--mt:#33260b;--l:#9cc0ff;--lt:#15264a;--i:#c5cad2;--it:#2b2e33;--ok:#7fdc9d;--okt:#10301c}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;padding:2rem 1rem 3rem;background:var(--bg);color:var(--fg);font:1rem/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;overflow-wrap:anywhere}
header,body>section,nav,main,footer{max-width:72rem;margin:0 auto 1.5rem}
h1,h2,h3,h4{line-height:1.3;margin:0}
h1{font-size:1.75rem;letter-spacing:-.01em}
h2{font-size:1.25rem;margin-bottom:.75rem}
h3,h4{display:flex;flex-wrap:wrap;align-items:baseline}
h3{font-size:1rem;gap:.25rem .75rem}
h4{font-size:1.0625rem;gap:.5rem}
p{margin:.5rem 0;max-width:80ch}
a{color:var(--ac);text-underline-offset:.15em}
code,pre{font-family:var(--mono);font-size:.875em}
:focus-visible{outline:3px solid var(--ring);outline-offset:2px;border-radius:2px}
.skip{position:absolute;left:1rem;top:-10rem;padding:.5rem 1rem;background:var(--card);border:1px solid var(--ln);border-radius:.375rem}
.skip:focus{top:1rem}
.sub{color:var(--mu);margin-top:.25rem}
.card{background:var(--card);border:1px solid var(--ln);border-radius:.75rem;padding:1.25rem 1.5rem}
.c{--s:var(--c);--t:var(--ct)}.h{--s:var(--h);--t:var(--ht)}.m{--s:var(--m);--t:var(--mt)}.l{--s:var(--l);--t:var(--lt)}.i,.u{--s:var(--i);--t:var(--it)}
.v-ok{--s:var(--ok);--t:var(--okt)}.v-blocked{--s:var(--h);--t:var(--ht)}.v-error{--s:var(--c);--t:var(--ct)}.v-status{--s:var(--l);--t:var(--lt)}
.v{margin:0 0 1rem;max-width:none;padding:.75rem 1rem;background:var(--t);border:1px solid var(--s);border-left-width:.375rem;border-radius:.5rem}
.v strong{color:var(--s)}
.n{list-style:none;margin:0 0 1rem;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(7.5rem,1fr));gap:.5rem}
.n li{padding:.5rem .75rem;border:1px solid var(--ln);border-top:.25rem solid var(--s);border-radius:.5rem}
.n b{display:block;font-size:1.5rem;line-height:1.2}
.n .z{color:var(--mu);border-top-color:var(--ln)}
.score{color:var(--ring)}
.e{list-style:none;margin:.75rem 0;padding:.5rem .75rem;background:var(--code);border-radius:.5rem;font:.875rem/1.6 var(--mono);white-space:pre-wrap}
.err{color:var(--h)}
.toc{margin:0;padding-left:1.5rem}
.toc a{display:block;padding:.25rem 0}
.to{font-size:1rem;margin:1rem 0 .25rem}
.own{margin:2rem 0 .75rem;padding-top:1rem;border-top:1px solid var(--ln);font-size:1.125rem}
[id^=file-]{margin:1.25rem 0 1.75rem;scroll-margin-top:1rem}
h3 small{color:var(--mu);font-weight:400;font-size:.875rem}
summary{cursor:pointer;display:list-item;width:fit-content;min-height:1.5rem;padding:.25rem 0;color:var(--ac);font-size:.875rem;font-weight:600}
.f{background:var(--card);border:1px solid var(--ln);border-radius:.75rem;padding:1rem 1.25rem;margin:.75rem 0}
.b{display:inline-block;padding:0 .5rem;border:1px solid var(--s);border-radius:1rem;background:var(--t);color:var(--s);font-size:.75rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;line-height:1.4rem}
.x{display:flex;flex-wrap:wrap;gap:.25rem 1rem;color:var(--mu);font-size:.875rem;max-width:none}
.k{color:var(--h);border:1px solid var(--h);border-radius:.25rem;padding:0 .375rem}
pre{margin:.75rem 0;padding:.75rem 1rem;background:var(--code);border:1px solid var(--ln);border-radius:.5rem;overflow-x:auto;white-space:pre;line-height:1.5}
pre code{font-size:1em}
.t{margin-top:.5rem;color:var(--mu);font-size:.875rem}
.t span+span{margin-left:1rem}
.pt{display:none}
.ls{margin:0;padding-left:1.25rem}
@media (max-width:40rem){body{padding:1.25rem .75rem 2rem}.card{padding:1rem}.f{padding:.875rem 1rem}}
footer{color:var(--mu);font-size:.875rem;border-top:1px solid var(--ln);padding-top:1rem}
@media (prefers-reduced-motion:no-preference){html{scroll-behavior:smooth}}
@media (prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
@media print{*{background:none!important;box-shadow:none!important}body{padding:0;color:#000}.skip{display:none}summary{list-style:none;color:inherit}a{color:inherit;text-decoration:none}pre{white-space:pre-wrap;overflow:visible}.f,.n li{break-inside:avoid}details::details-content{content-visibility:visible}@supports not selector(::details-content){.pt{display:block;font-size:.875rem}.pt[data-t]::before{content:"Check ID " attr(data-t)}.pt[data-t][data-b]::after{content:" · " attr(data-b)}.pt[data-b]:not([data-t])::after{content:attr(data-b)}}}
`
