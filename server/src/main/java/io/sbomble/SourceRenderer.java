/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Location;

import java.nio.charset.Charset;
import java.nio.charset.IllegalCharsetNameException;
import java.nio.charset.StandardCharsets;
import java.nio.charset.UnsupportedCharsetException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Renders the SBOM document as a page that can be read: the document itself, line by line, numbered, with
 * the lines a node was defined on marked.
 *
 * <p>This is the document and not a view of it -- the same bytes <code>GET /raw</code> serves, laid out
 * so that a line can be pointed at. Nothing is reformatted, reordered or pretty printed: the line numbers
 * a node records are the line numbers of the file as it was given to the server, so the text has to be
 * the text of that file for them to mean anything.</p>
 *
 * <p>Everything the page needs is in it -- the style and the script are inline, the document is already
 * there -- so that it works without a network and can be saved as it is. The lines to mark are given as
 * {@link Location}s, and the page is written so that the url it was opened with says which they are: the
 * line numbers are links, and clicking one makes the url address that line.</p>
 *
 * @author jens dietrich
 */
public class SourceRenderer {

    /** the encoding an XML document declares for itself */
    private static final Pattern XML_ENCODING =
            Pattern.compile("<\\?xml[^>]*encoding\\s*=\\s*[\"']([A-Za-z0-9._:-]+)[\"']");

    /** how far into the document the XML declaration is looked for */
    private static final int DECLARATION_LENGTH = 200;

    /**
     * Renders the document.
     *
     * @param document the document, byte for byte as it arrived
     * @param encoding how it is serialised, <code>json</code> or <code>xml</code>, may be null
     * @param fileName the name the document arrived under, may be null
     * @param subtitle a line about the document shown in the header, may be null
     * @param highlighted the lines to mark, in the order they were asked for, may be empty
     */
    public String render(byte[] document, String encoding, String fileName, String subtitle,
                         List<Location> highlighted) {
        String[] lines = split(decode(document, encoding));
        List<Location> marked = highlighted == null ? new ArrayList<Location>() : highlighted;
        int scrollTo = firstLine(marked, lines.length);
        String name = fileName == null || fileName.trim().isEmpty() ? "the SBOM document" : fileName;

        StringBuilder html = new StringBuilder(4096 + Math.min(lines.length, 200000) * 64);
        html.append("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
            .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
            .append("<title>").append(escape(name)).append(" — sbomble</title>\n")
            .append(STYLE)
            .append("</head>\n<body>\n<header>\n")
            .append("<span class=\"title\">").append(escape(name)).append("</span>\n");
        if (subtitle != null && !subtitle.trim().isEmpty()) {
            html.append("<span class=\"meta\">").append(escape(subtitle)).append("</span>\n");
        }
        html.append("<span class=\"meta\">").append(lines.length)
            .append(lines.length == 1 ? " line" : " lines").append("</span>\n")
            .append("<span class=\"spacer\"></span>\n")
            .append("<span class=\"meta\" id=\"marked\">").append(describe(marked)).append("</span>\n")
            .append("<button type=\"button\" id=\"copy\" title=\"Copy the address of this view, ")
            .append("including the lines that are marked\">copy link</button>\n")
            .append("<a href=\"raw\" target=\"_blank\" rel=\"noopener\" ")
            .append("title=\"The document itself, as the server was given it\">[show raw]</a>\n")
            .append("</header>\n<main>\n<table class=\"src\"><tbody>\n");

        for (int number = 1; number <= lines.length; number++) {
            if (marks(marked, number)) {
                // the first line that is marked is where the view is scrolled to, and it carries the
                // edge that shows where the marked part of the document begins
                html.append("<tr class=\"").append(number == scrollTo ? "hl start" : "hl")
                    .append("\" id=\"L").append(number).append('"');
            } else {
                html.append("<tr id=\"L").append(number).append('"');
            }
            html.append("><td class=\"n\"><a href=\"?lines=").append(number).append("#L").append(number)
                .append("\">").append(number).append("</a></td><td class=\"c\">")
                .append(escape(lines[number - 1]))
                .append("</td></tr>\n");
        }
        html.append("</tbody></table>\n</main>\n")
            .append(script(scrollTo))
            .append("</body>\n</html>\n");
        return html.toString();
    }

    /** The first line that is marked, 0 if none is. */
    private int firstLine(List<Location> marked, int lineCount) {
        int first = 0;
        for (Location location : marked) {
            if (location.getFirstLine() <= lineCount && (first == 0 || location.getFirstLine() < first)) {
                first = location.getFirstLine();
            }
        }
        return first;
    }

    private boolean marks(List<Location> marked, int line) {
        for (Location location : marked) {
            if (location.contains(line)) {
                return true;
            }
        }
        return false;
    }

    /** What the header says about the lines that are marked. */
    private String describe(List<Location> marked) {
        if (marked.isEmpty()) {
            return "";
        }
        return (marked.size() == 1 && marked.get(0).getLineCount() == 1 ? "line " : "lines ")
                + escape(Location.format(marked));
    }

    /**
     * Splits the text into lines, keeping empty ones and accepting every line ending -- the document is
     * shown as it is, and its line numbers have to be the ones a parser counted.
     */
    static String[] split(String text) {
        List<String> lines = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\n' || c == '\r') {
                lines.add(text.substring(start, i));
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                    i++;
                }
                start = i + 1;
            }
        }
        if (start < text.length() || lines.isEmpty()) {
            lines.add(text.substring(start));
        }
        return lines.toArray(new String[0]);
    }

    /**
     * Decodes the document. JSON is UTF-8 by definition; an XML document declares its own encoding, and a
     * byte order mark overrides both. Anything that cannot be decoded as the encoding that was worked out
     * is read as UTF-8 with the replacement character rather than refused -- this view is for reading, and
     * a document that is mostly legible is better than a page that is not there.
     */
    static String decode(byte[] document, String encoding) {
        if (document == null || document.length == 0) {
            return "";
        }
        if (document.length >= 3 && (document[0] & 0xFF) == 0xEF && (document[1] & 0xFF) == 0xBB
            && (document[2] & 0xFF) == 0xBF) {
            return new String(document, 3, document.length - 3, StandardCharsets.UTF_8);
        }
        if (document.length >= 2 && (document[0] & 0xFF) == 0xFE && (document[1] & 0xFF) == 0xFF) {
            return new String(document, 2, document.length - 2, StandardCharsets.UTF_16BE);
        }
        if (document.length >= 2 && (document[0] & 0xFF) == 0xFF && (document[1] & 0xFF) == 0xFE) {
            return new String(document, 2, document.length - 2, StandardCharsets.UTF_16LE);
        }
        Charset charset = StandardCharsets.UTF_8;
        if ("xml".equals(encoding)) {
            Charset declared = declaredCharset(document);
            if (declared != null) {
                charset = declared;
            }
        }
        return new String(document, charset);
    }

    /** The encoding an XML document declares, null if it declares none or one this runtime does not have. */
    private static Charset declaredCharset(byte[] document) {
        String declaration = new String(document, 0,
                Math.min(document.length, DECLARATION_LENGTH), StandardCharsets.ISO_8859_1);
        Matcher matcher = XML_ENCODING.matcher(declaration);
        if (!matcher.find()) {
            return null;
        }
        try {
            return Charset.forName(matcher.group(1));
        } catch (IllegalCharsetNameException | UnsupportedCharsetException x) {
            return null;
        }
    }

    /** Escapes text for HTML. */
    static String escape(String text) {
        if (text == null) {
            return "";
        }
        StringBuilder escaped = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&': escaped.append("&amp;"); break;
                case '<': escaped.append("&lt;"); break;
                case '>': escaped.append("&gt;"); break;
                case '"': escaped.append("&quot;"); break;
                case '\'': escaped.append("&#39;"); break;
                default: escaped.append(c);
            }
        }
        return escaped.toString();
    }

    private String script(int scrollTo) {
        return "<script>\n"
             + "(function(){\n"
             + "  var start = document.querySelector('tr.hl.start') || document.getElementById('L"
             + Math.max(scrollTo, 1) + "');\n"
             + "  // the marked lines are what this view was opened for, so they are brought into sight\n"
             + "  if(start && " + (scrollTo > 0 ? "true" : "false") + "){\n"
             + "    start.scrollIntoView({block:'center'});\n"
             + "  }\n"
             + "  var copy = document.getElementById('copy');\n"
             + "  if(copy){\n"
             + "    copy.addEventListener('click', function(){\n"
             + "      var url = window.location.href;\n"
             + "      var done = function(){ copy.textContent = 'copied'; \n"
             + "        window.setTimeout(function(){ copy.textContent = 'copy link'; }, 1200); };\n"
             + "      if(navigator.clipboard && navigator.clipboard.writeText){\n"
             + "        navigator.clipboard.writeText(url).then(done, function(){});\n"
             + "      }\n"
             + "    });\n"
             + "  }\n"
             + "  // a click on a line number marks that line and makes the url address it, so that the\n"
             + "  // view can be linked to -- without reloading the document to do it\n"
             + "  document.addEventListener('click', function(e){\n"
             + "    var link = e.target.closest ? e.target.closest('td.n > a') : null;\n"
             + "    if(!link){ return; }\n"
             + "    e.preventDefault();\n"
             + "    var row = link.closest('tr');\n"
             + "    if(!row){ return; }\n"
             + "    var line = row.id.substring(1);\n"
             + "    document.querySelectorAll('tr.hl').forEach(function(tr){ tr.className = ''; });\n"
             + "    row.className = 'hl start';\n"
             + "    var marked = document.getElementById('marked');\n"
             + "    if(marked){ marked.textContent = 'line ' + line; }\n"
             + "    window.history.replaceState(null, '', '?lines=' + line + '#L' + line);\n"
             + "  });\n"
             + "})();\n"
             + "</script>\n";
    }

    /** The style of the page, inline so that it needs nothing from anywhere. */
    private static final String STYLE =
          "<style>\n"
        + "  :root{--bg:#ffffff;--fg:#1f2328;--muted:#59636e;--border:#d0d7de;--chrome:#f6f8fa;\n"
        + "        --accent:#0969da;--mark:#fff3d4;--mark-edge:#ff8c00}\n"
        + "  @media (prefers-color-scheme: dark){\n"
        + "    :root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--border:#30363d;--chrome:#161b22;\n"
        + "          --accent:#4493f8;--mark:#3a2d12;--mark-edge:#ff8c00}\n"
        + "  }\n"
        + "  *{box-sizing:border-box}\n"
        + "  html,body{margin:0}\n"
        + "  body{background:var(--bg);color:var(--fg);\n"
        + "       font:16px/1.6 -apple-system,BlinkMacSystemFont,\"Segoe UI\",Helvetica,Arial,sans-serif}\n"
        + "  header{position:sticky;top:0;z-index:10;display:flex;gap:.6rem;align-items:center;\n"
        + "    padding:.55rem .9rem;background:var(--chrome);border-bottom:1px solid var(--border);\n"
        + "    flex-wrap:wrap}\n"
        + "  header .title{font-weight:600}\n"
        + "  header .meta{color:var(--muted);font-size:.85rem}\n"
        + "  header .spacer{margin-left:auto}\n"
        + "  header a{color:var(--accent);font-size:.85rem;text-decoration:none}\n"
        + "  header a:hover{text-decoration:underline}\n"
        + "  button{font:inherit;font-size:.85rem;cursor:pointer;border:1px solid var(--border);\n"
        + "    background:var(--bg);color:var(--fg);border-radius:6px;padding:.32rem .7rem}\n"
        + "  button:hover{border-color:var(--accent);color:var(--accent)}\n"
        + "  main{padding:0 0 6rem}\n"
        + "  table.src{border-collapse:collapse;width:100%;\n"
        + "    font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;tab-size:2}\n"
        + "  table.src td{padding:0 .5rem;vertical-align:top}\n"
        + "  table.src td.n{width:1%;text-align:right;user-select:none;color:var(--muted);\n"
        + "    background:var(--chrome);border-right:1px solid var(--border);position:sticky;left:0}\n"
        + "  table.src td.n a{color:inherit;text-decoration:none;display:block}\n"
        + "  table.src td.n a:hover{color:var(--accent)}\n"
        + "  table.src td.c{white-space:pre;width:100%}\n"
        + "  /* the lines this view was opened for, in the colour the figure uses for a selection */\n"
        + "  table.src tr.hl td{background:var(--mark)}\n"
        + "  table.src tr.hl td.n{box-shadow:inset 3px 0 0 var(--mark-edge);font-weight:600;\n"
        + "    color:var(--fg)}\n"
        + "  table.src tr.hl.start td{box-shadow:inset 0 2px 0 var(--mark-edge)}\n"
        + "  table.src tr.hl.start td.n{box-shadow:inset 3px 0 0 var(--mark-edge),inset 0 2px 0 var(--mark-edge)}\n"
        + "</style>\n";
}
