"""Compile a static, self-contained landscape collection. No network at build time."""

import html
import json
from pathlib import Path
from string import Template


BASE = Path(__file__).resolve().parent
SITE = BASE / "site"


def esc(text):
    return html.escape(str(text), quote=True)


def icon(name):
    paths = {
        "search": '<circle cx="10.7" cy="10.7" r="7.5"/><path d="m16.5 16.5 4.7 4.7"/>',
        "bookmark": '<path d="M6 3.5h12a1 1 0 0 1 1 1V21l-7-4.6L5 21V4.5a1 1 0 0 1 1-1Z"/>',
        "left": '<path d="M20 12H4m7-7-7 7 7 7"/>',
        "right": '<path d="M4 12h16m-7-7 7 7-7 7"/>',
        "up": '<path d="M12 20V4m-7 7 7-7 7 7"/>',
        "menu": '<path d="M3 6h18M3 12h18M3 18h18"/>',
        "close": '<path d="m5 5 14 14m0-14L5 19"/>',
        "pin": '<path d="M19.5 10c0 5-7.5 12-7.5 12S4.5 15 4.5 10a7.5 7.5 0 0 1 15 0Z"/><circle cx="12" cy="10" r="2.5"/>',
        "link": '<path d="m9.5 14.5 5-5M7.5 11.5 6 13a4 4 0 0 0 5.7 5.7l3-3M16.5 12.5 18 11a4 4 0 0 0-5.7-5.7l-3 3"/>',
        "print": '<path d="M6 8V3h12v5M6 17H3V8h18v9h-3M6 14h12v7H6zm11-3h.5"/>',
    }
    return ('<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + paths[name] + '</svg>')


def compile_site():
    """Use relative links so the same release can be opened from disk or served at /."""
    files = {p.relative_to(BASE).as_posix().replace("site/", "field/", 1): p.read_bytes()
             for p in sorted(SITE.rglob("*")) if p.is_file()
             and p.suffix in (".webp", ".woff2", ".txt", ".css", ".js", ".svg")}
    template = Template((BASE / "index.html").read_text())
    catalog = json.loads((SITE / "collection.json").read_text())
    photos = json.loads((SITE / "images.json").read_text())
    guides, notes = catalog["guides"], catalog["essays"]
    by_id = {x["key"]: x for x in guides + notes}
    order = "arches olympic crater-lake yosemite dunes yellowstone redwood bryce rainier smokies tetons canyon".split()
    assert set(order) == {g["key"] for g in guides} and len(photos) >= len(order)
    icons = {x: icon(x) for x in ("search", "bookmark", "menu", "up", "close")}
    right = icon("right")

    def image(name, alt, extra="", eager=False):
        info = photos[name]
        attr = 'loading="lazy" decoding="async"' if not eager else 'fetchpriority="high"'
        return (f'<img src="@ASSETS@images/{name}.webp" width="{info["width"]}" height="{info["height"]}" '
                f'alt="{esc(alt)}" {attr}{extra}>')

    def save(x, button=False):
        return ('<button class="' + ("control" if button else "bookmark") + '" '
                f'data-save="{x["key"]}" data-title="{esc(x["title"])}" aria-label="Save · {esc(x["title"])}" '
                'aria-pressed="false">' + icons["bookmark"] + ("<span>Save</span>" if button else "") + "</button>")

    def card(x):
        note = "image" in x
        meta = ("Field note" if note else esc(x["place"]) + f'<span>{esc(x["terrain"])}</span>')
        return ('<article class="card' + (' note' if note else '') + '">'
                f'<a href="@ASSETS@{x["key"]}.html"><div class="thumb">'
                + image(x.get("image", x["key"]), x["alt"]) + '</div>'
                f'<div class="card-top">{meta}</div><h3>{esc(x["title"])}</h3><p>{esc(x["hook"])}</p></a>'
                + save(x) + '</article>')

    def figure(name, alt, caption="", lead=False):
        return ('<figure' + (' class="lead-photo"' if lead else '') + '>' + image(name, alt, eager=lead)
                + '<figcaption>' + (esc(caption) + ' ' if caption else '')
                + f'<a href="sources.html#{name}">{esc(photos[name]["credit"])}</a></figcaption></figure>')

    results = []
    for x in guides + notes:
        meta = (x["place"] + " · " + x["terrain"]) if "place" in x else "Field note"
        keywords = " ".join([x["title"], x["hook"], meta, x["subtitle"], x["alt"], *x["body"]])
        # An index of distinct words keeps the in-browser search independent of external APIs.
        search = " ".join(dict.fromkeys(esc(keywords.lower()).split()))
        results.append(f'<a href="@ASSETS@{x["key"]}.html" data-key="{x["key"]}" data-text="{search}">'
                       f'<span><b>{esc(x["title"])}</b><small>{esc(meta)}</small></span>{right}</a>')

    def page(key, title, desc, body):
        filename = "index.html" if not key else "field/" + key + ".html"
        home, assets = ("../index.html", "") if key else ("index.html", "field/")
        result = template.substitute(title=esc(title), description=esc(desc), body=body,
                                     home=home, assets=assets, results="".join(results), **icons)
        files[filename] = result.replace("@ASSETS@", assets).encode()

    slides = []
    chosen = guides[:3]
    for i, item in enumerate(chosen):
        slides.append('<article data-slide' + (" hidden" if i else "") + '>'
                      + image(item["key"], item["alt"], ' class="cover"', not i)
                      + '<div class="wrap hero-copy"><div class="eyebrow locations">'
                      + icon("pin") + esc(item["place"]) + '<i></i>Featured guide</div>'
                      + f'<h2>{esc(item["title"])}</h2><p>{esc(item["hook"])}</p>'
                      + f'<a class="pill" href="field/{item["key"]}.html">Read the guide {right}</a></div></article>')
    dots = ''.join(f'<button data-dot="{i}" aria-label="Show {item["title"]}" aria-current="'
                   + ("false" if i else "true") + '"></button>' for i, item in enumerate(chosen))
    filters = ''.join(f'<button data-filter="{k}" aria-pressed="' + ("true" if k == "All" else "false")
                      + '">' + k + '</button>' for k in ("All", "Mountains", "Forests", "Canyons", "Desert", "Water"))
    collection = ''.join(card(by_id[k]).replace('class="card"', f'class="card" data-terrain="{by_id[k]["terrain"]}"')
                         for k in order)
    homepage = f"""
<h1 class="sr">An independent field guide to American landscapes</h1>
<section class="feature" aria-label="Featured guides" aria-roledescription="carousel">
{''.join(slides)}
<div class="wrap slider">
<div class="slide-count"><span id="position">01</span><div class="ticks">{dots}</div><span>03</span></div>
<button class="circle" id="prev" aria-label="Previous guide">{icon('left')}</button>
<button class="circle" id="next" aria-label="Next guide">{right}</button>
<span id="announcement" class="sr" aria-live="polite"></span></div>
</section>
<section class="wrap guides" id="guides">
<div class="split"><h2>Explore the landscapes</h2><div class="filters" role="group" aria-label="Filter guides by landscape">{filters}</div></div>
<div id="visible" class="sr" aria-live="polite"></div>
<div class="grid">{collection}</div>
</section>
<section id="notes"><div class="wrap">
<div class="split"><h2>Field notes</h2><a class="textlink" href="field/index.html">Place index {right}</a></div>
<div class="notes-grid">{''.join(card(x) for x in notes)}</div>
</div></section>"""
    page("", "American landscapes", "Explore national parks across the United States through photography and short guides to their geology, forests and water.", homepage)

    for item in guides + notes:
        note = "image" in item
        section = "Field note" if note else "Field guide"
        place = "Photography" if note else item["place"]
        blocks = [f'<p>{esc(p)}</p>' for p in item["body"]]
        if note:
            alt = item["secondAlt"]
            blocks.insert(3, figure(item["second"], alt))
        else:
            blocks.append(f'<aside><b class="eyebrow">Look again</b><p>{esc(item["look"])}</p></aside>')
        refs = item.get("sources") or [by_id[key]["sources"][0] for key in item["related"]]
        links = "".join(f'<a href="{esc(url)}" rel="noreferrer">{esc(label)} ↗</a>' for label, url in refs)
        related = "".join(card(by_id[k]) for k in item["related"])
        intro = figure(item.get("image", item["key"]), item["alt"], item.get("caption", ""), True)
        body = f"""
<article class="reading">
<header class="reading-head">
<div class="eyebrow locations"><a href="../index.html#{'notes' if note else 'guides'}">{section}s</a><i></i>{esc(place)}</div>
<h1>{esc(item['title'])}</h1><p class="standfirst">{esc(item['hook'])}</p>
<div class="actions">{save(item, True)}
<button class="control" id="copy">{icon('link')}<span>Copy link</span></button>
<button class="control" id="print">{icon('print')}<span>Print</span></button></div>
</header>
{intro}
<div class="prose"><h2>{esc(item['subtitle'])}</h2>
{''.join(blocks)}
<div class="sources"><b class="eyebrow">Further reading · National Park Service</b>{links}</div>
</div>
<section class="related"><h2>Continue exploring</h2><div>{related}</div></section>
</article>"""
        page(item["key"], item["title"], item["hook"], body)

    def reference(name, title, summary, main):
        page(name, title, summary, f'<article class="reference"><div class="eyebrow meta">@@BRAND@@</div>'
             f'<h1>{esc(title)}</h1><p class="standfirst">{esc(summary)}</p>{main}</article>')

    rows = ''.join(f'<a href="{x["key"]}.html"><strong>{esc(x["title"])}</strong>'
                   f'<small>{esc(x["place"])}</small>{right}</a>' for x in sorted(guides, key=lambda g: g["title"]))
    reference("index", "Place index", "Twelve landmarks in the United States, arranged alphabetically.",
              '<div class="idx">' + rows + '</div>')
    reference("about", "About the project", "An independent collection of short, illustrated guides to the American landscape.",
              """<div class="prose">
<h2>Begin with a photograph</h2>
<p>Look at the foot of a mountain, the shadow below a ledge or a row of trees on a forest floor. A small detail can explain a surprisingly large part of the scene. Each guide starts with a photograph and a question about what’s visible in it.</p>
<p>The <a href="../index.html#guides">field guides</a> focus on one place at a time. In <a href="../index.html#notes">field notes</a>, pairs of photographs invite a closer look at light, distance and the shapes left behind by water.</p>
<h2>How to use the collection</h2>
<p>Filter the guides by landscape or press the slash key to search by name, state or subject. Use the bookmark on a photograph to keep a reading list in this browser. Each guide also has a print layout.</p>
<h2>Sources and scope</h2>
<p>The text was prepared with AI assistance using public reference material. Photographs are credited to the National Park Service and the photographers listed with each image. For the source of a photograph, see <a href="sources.html">sources and credits</a>.</p>
<p>This independent project has no affiliation with the National Park Service. The guides discuss landscape features. For current access, conditions and park rules, consult the relevant park directly.</p></div>""")
    reference("privacy", "Privacy", "Reading and searching this collection requires no account.",
              """<div class="prose">
<h2>On this site</h2>
<p>Search runs in your browser. The site does not send search terms to a server, use analytics cookies or load advertising, remote fonts or third-party tracking scripts. The photos, fonts and code are served alongside these pages.</p>
<h2>Saved reading</h2>
<p>If you select a bookmark, this browser stores a list of article identifiers in local storage. It stays on this device until you remove those entries, use <strong>Clear saved</strong> in the Saved menu, or clear your browser’s site data. Anyone who shares this browser profile may see that list.</p>
<h2>Page requests</h2>
<p>To deliver a page, the server receives connection details including an IP address and the requested path. Hosting and network services may process technical records for delivery, security and troubleshooting. The reading list is not part of these requests.</p>
<h2>External references</h2>
<p>Links to source material take you to other sites. Their own privacy practices apply when you follow a link.</p></div>""")
    credits = []
    names = {x.get("image", x["key"]): x["title"] for x in guides + notes}
    names["tenaya"] = "Tenaya Lake"
    for ident in sorted(names, key=names.get):
        info = photos[ident]
        credits.append(f'<div class="creditrow" id="{ident}">' + image(ident, "") +
                       f'<div><h3>{esc(names[ident])}</h3><p>{esc(info["credit"])}</p>'
                       f'<a href="{esc(info["source"])}" rel="noreferrer">Original photograph ↗</a> · '
                       f'<a href="https://www.nps.gov/{info["park"]}/" rel="noreferrer">Park ↗</a></div></div>')
    reference("sources", "Sources & credits", "Photographs from the U.S. National Park Service, with the original image credits.",
              '<div class="prose"><p>Images are resized for the web. Each field guide links to the park’s reference pages. '
              'Photographic credits refer to the images alone and do not imply endorsement.</p></div>'
              + ''.join(credits) + '<div class="prose"><h2>Type</h2><p>This site uses '
              '<a href="fonts/newsreader-license.txt">Newsreader</a> and <a href="fonts/dm-sans-license.txt">DM Sans</a>, '
              'distributed under the SIL Open Font License.</p></div>')
    return files
