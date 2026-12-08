function (view, maxBytes, scoped) {
    const markdown = view === 'markdown';
    const root = scoped ? globalThis.octoiiObservationRoot : (
        markdown ? document.querySelector('main') ?? document.querySelector('article') ??
            document.querySelector('[role="main"]') ?? document.body : document.documentElement
    );
    const links = [];
    let remaining = maxBytes + 1;
    let visited = 0;
    let truncated = false;
    const markup = value => value.replace(/[&<>"']/g, ch =>
        ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'})[ch]);
    const mdText = value => value.replace(/[\\`*_[\]<>|]/g, '\\$&');
    const hidden = element => element.hidden || element.getAttribute('aria-hidden') === 'true' ||
        getComputedStyle(element).display === 'none' || getComputedStyle(element).visibility !== 'visible' ||
        getComputedStyle(element).opacity === '0';
    const secret = element => ['password','hidden'].includes(element.type) ||
        /(?:^|[-_])(?:csrf|xsrf|otp|token|secret|password|authorization)(?:$|[-_])/i.test(element.name ?? '') ||
        (element.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).some(token =>
            ['current-password','new-password','one-time-code'].includes(token) || token.startsWith('cc-')
        );
    const link = (element, attribute) => {
        try {
            const value = new URL(element.getAttribute(attribute), document.baseURI);
            if (!['http:','https:'].includes(value.protocol) || links.length >= 1024) return '';
            return '@@OCTOII_URL_' + (links.push(value.href) - 1) + '@@';
        } catch { return ''; }
    };
    function append(parts, value) {
        if (value.length > remaining) truncated = true;
        parts.push(value.slice(0, remaining));
        remaining = Math.max(0, remaining - value.length);
    }
    function children(element, depth, render) {
        const output = [];
        for (const child of element.childNodes) {
            if (remaining === 0) { truncated = true; break; }
            output.push(render(child, depth + 1));
        }
        return output.join('');
    }
    function nodeText(node, transform) {
        const output = [];
        const value = node.nodeValue ?? '';
        if (value.length > remaining) truncated = true;
        append(output, transform(value.slice(0, remaining + 1)));
        return output.join('');
    }
    function skip(node, depth) {
        if (++visited > 20000 || depth > 64) { truncated = true; return true; }
        if (!(node instanceof Element)) return true;
        return ['SCRIPT','STYLE','NOSCRIPT','TEMPLATE','IFRAME','OBJECT','EMBED','SVG'].includes(node.tagName);
    }
    function html(node, depth) {
        if (node.nodeType === Node.TEXT_NODE) return nodeText(node, markup);
        if (skip(node, depth)) return '';
        const tag = node.localName;
        const attributes = [];
        for (const name of ['href','src','title','alt','role','id','class','aria-label','type','name','value','colspan','rowspan','lang']) {
            if (!node.hasAttribute(name) || (name === 'value' && secret(node))) continue;
            const value = name === 'href' || name === 'src' ? link(node, name) : markup(node.getAttribute(name).slice(0, 2048));
            if (value) attributes.push(' ' + name + '="' + value + '"');
        }
        const output = [];
        append(output, '<' + tag + attributes.join('') + '>');
        if (['area','base','br','col','hr','img','input','link','meta','source','wbr'].includes(tag)) return output.join('');
        if (!secret(node)) output.push(children(node, depth, html));
        append(output, '</' + tag + '>');
        return output.join('');
    }
    function md(node, depth) {
        if (node.nodeType === Node.TEXT_NODE) return nodeText(node, value => mdText(value.replace(/\s+/g, ' ')));
        if (skip(node, depth) || hidden(node) || secret(node) ||
            ['INPUT','TEXTAREA','SELECT'].includes(node.tagName) ||
            ((!scoped || depth > 0) && ['NAV','HEADER','FOOTER','ASIDE'].includes(node.tagName))) return '';
        if (node.matches('pre')) {
            const raw = (node.textContent ?? '').slice(0, remaining + 1);
            const fence = '`'.repeat(1 + Math.max(2, ...Array.from(raw.matchAll(/`+/g), m => Math.min(64, m[0].length))));
            const output = [];
            append(output, '\n\n' + fence + '\n' + raw + '\n' + fence + '\n\n');
            return output.join('');
        }
        if (node.matches('table')) {
            if (node.rows.length > 100) truncated = true;
            const rows = Array.from(node.rows).slice(0, 100);
            const output = [];
            for (const [index, row] of rows.entries()) {
                if (remaining === 0) { truncated = true; break; }
                if (row.cells.length > 32) truncated = true;
                const cells = Array.from(row.cells).slice(0, 32).map(cell => children(cell, depth, md).trim());
                if (cells.length === 0) continue;
                append(output, '\n| ' + cells.join(' | ') + ' |');
                if (index === 0) append(output, '\n| ' + cells.map(() => '---').join(' | ') + ' |');
            }
            return '\n' + output.join('') + '\n\n';
        }
        const inner = children(node, depth, md);
        const output = [];
        const heading = /^H([1-6])$/.exec(node.tagName);
        if (heading) return '\n\n' + '#'.repeat(Number(heading[1])) + ' ' + inner.trim() + '\n\n';
        switch (node.tagName) {
            case 'A': {
                const url = link(node, 'href');
                if (!url) return inner;
                append(output, '[' + inner.trim() + '](' + url + ')');
                return output.join('');
            }
            case 'P': case 'ARTICLE': case 'SECTION': case 'UL': case 'OL':
                return '\n\n' + inner.trim() + '\n\n';
            case 'BR': return '\n';
            case 'LI': return '\n' + (node.parentElement?.tagName === 'OL' ? '1. ' : '- ') + inner.trim();
            case 'BLOCKQUOTE': return '\n\n' + inner.trim().split('\n').map(line => '> ' + line).join('\n') + '\n\n';
            case 'CODE': return '`' + inner + '`';
            case 'B': case 'STRONG': return '**' + inner + '**';
            case 'I': case 'EM': return '*' + inner + '*';
            default: return inner;
        }
    }
    const content = root ? (markdown ? md(root, 0).trim() : html(root, 0)) : '';
    return {content, links, truncated};
}
