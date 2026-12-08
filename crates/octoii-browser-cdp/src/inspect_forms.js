    if (window !== window.top || location.href !== url) return null;
    const result = Object.create(null);
    const forms = [];
    let nextNode = 0;
    const reference = node => {
        const key = 'n' + nextNode++;
        result[key] = node;
        return key;
    };
    // Bound the input to final UTF-8 sanitization on the client.
    const short = text => text.slice(0, 128);
    const autocomplete = element => short(element.getAttribute('autocomplete') ?? '')
        .toLowerCase().trim().split(/\s+/).filter(Boolean);
    const meaningful = (element, tokens) => element.type === 'password' ||
        tokens.some(token => ['username','current-password','new-password','one-time-code','webauthn'].includes(token));
    const label = element => {
        const aria = element.getAttribute('aria-label');
        if (aria) return short(aria);
        const walkerRoot = element.labels?.[0];
        if (!walkerRoot) return '';
        const walker = document.createTreeWalker(walkerRoot, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, node => {
            if (node.nodeType === Node.TEXT_NODE) return NodeFilter.FILTER_ACCEPT;
            return node.matches('input,select,textarea,button,script,style,template') ?
                NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT;
        });
        let text = '';
        for (let visited = 0; visited < 128 && text.length < 128; visited++) {
            const node = walker.nextNode();
            if (!node) break;
            if (node.nodeType === Node.TEXT_NODE) text += short(node.nodeValue);
        }
        return short(text).trim();
    };
    const kind = fields => {
        const tokens = fields.flatMap(field => field.autocomplete);
        if (tokens.some(token => token.startsWith('cc-'))) return 'payment';
        if (tokens.includes('one-time-code')) return 'two_factor';
        if (tokens.includes('webauthn')) return 'passkey';
        if (fields.some(field => field.input_type === 'password') ||
            tokens.some(token => ['username','current-password','new-password'].includes(token))) return 'login';
        if (tokens.some(token => ['name','given-name','additional-name','family-name','email','tel',
            'street-address','address-line1','address-line2','address-line3','address-level1','address-level2',
            'postal-code','country','country-name','organization'].includes(token)) ||
            fields.some(field => field.input_type === 'email' || field.input_type === 'tel')) return 'identity';
        return 'other';
    };
    const field = element => {
        const select = element instanceof HTMLSelectElement;
        const tokens = autocomplete(element);
        return {
            ref_id: reference(element), control: select ? 'select' : 'text', input_type: element.type,
            autocomplete: tokens, name_hint: short(element.name || element.id || ''), label: label(element),
            autofilled: autofilled(element), has_value: element.value.length !== 0, sensitive: sensitive(element),
            options: select ? {labels: Array.from({length: Math.min(element.options.length, 6)},
                (_, index) => short(element.options[index].label)), count: element.options.length} : null
        };
    };
    const addForm = (fields, form, submitter) => {
        const actionOrigin = form && destination(form, submitter)?.origin;
        forms.push({
            kind: kind(fields), action_origin: actionOrigin && actionOrigin.length <= 128 ? actionOrigin : null,
            fields, submit_ref_id: submitter ? reference(submitter) : null,
            webauthn_trigger_ref_id: fields.find(field => field.autocomplete.includes('webauthn'))?.ref_id ?? null
        });
    };
    for (let index = 0; index < Math.min(document.forms.length, 256) && forms.length < 16; index++) {
        const form = document.forms[index];
        const controls = formProperty(form, 'elements');
        const fields = [];
        let submitter;
        for (let offset = 0; offset < Math.min(controls.length, 256); offset++) {
            const element = controls[offset];
            if (element.form === form && fields.length < 64 && isField(element)) fields.push(field(element));
            if (!submitter && safeSubmitter(form, element)) submitter = element;
        }
        if (fields.length) addForm(fields, form, submitter);
    }
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_ELEMENT);
    for (let visited = 0; visited < 20000 && forms.length < 16; visited++) {
        const element = walker.nextNode();
        if (!element) break;
        if (!element.form && isField(element) && meaningful(element, autocomplete(element))) {
            addForm([field(element)], null, null);
        }
    }
    result.metadata = JSON.stringify({origin:location.origin, forms});
    return result;
