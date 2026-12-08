// Exact renderer scripts from octoii-browser-cdp, checked by the bridge protocol tests.
export const CONFIRM_FOCUSED = String.raw`function(){return this.ownerDocument===document && this.isConnected && this.getRootNode().activeElement===this && !this.matches(':disabled') && !this.readOnly && (this.isContentEditable || this instanceof HTMLTextAreaElement || this instanceof HTMLInputElement && ['text','email','password','tel','search','url','number'].includes(this.type))}`;

export const SELECT_FOCUSED = String.raw`function(){if(typeof this.select==='function'){this.select()}else if(this.isContentEditable){getSelection().selectAllChildren(this)}else{throw new Error()}}`;

export const INSPECT_FORMS = String.raw`function(url) {
    const autofilled = element => {
    try { if (element.matches(':autofill')) return true; } catch {}
    try { return element.matches(':-webkit-autofill'); } catch { return false; }
}
;
    const sensitive = element => element != null && (autofilled(element) || element.type === 'password' ||
    (element.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).some(token =>
        token === 'one-time-code' || token === 'current-password' ||
        token === 'new-password' || token.startsWith('cc-')))
;
    const visible = element => element.isConnected &&
        element.ownerDocument === document && element.getRootNode() === document &&
        element.getClientRects().length > 0 &&
        element.checkVisibility({opacityProperty:true, visibilityProperty:true});
    const isField = element =>
        (element instanceof HTMLInputElement && ['text','email','password','tel','search','url','number'].includes(element.type) ||
         element instanceof HTMLTextAreaElement || element instanceof HTMLSelectElement) &&
        !element.matches(':disabled') && !element.readOnly && visible(element);
    const isSubmitter = element =>
        (element instanceof HTMLButtonElement || element instanceof HTMLInputElement) &&
        element.type === 'submit' && !element.matches(':disabled') && visible(element);
    const formProperty = (form, key) => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, key).get.call(form);
    const destination = (form, submitter) => {
        const override = submitter?.hasAttribute('formaction');
        const action = override ? submitter.formAction : formProperty(form, 'action');
        try {
            const url = new URL(action);
            return ['http:','https:'].includes(url.protocol) && !url.username && !url.password ? url : null;
        } catch { return null; }
    };
    const safeSubmitter = (form, submitter) => {
        if (!isSubmitter(submitter) || submitter.form !== form || destination(form, submitter)?.origin !== location.origin)
            return false;
        const target = (submitter.getAttribute('formtarget') ?? Element.prototype.getAttribute.call(form, 'target')) ||
            document.querySelector('base[target]')?.getAttribute('target') || '_self';
        const method = submitter.hasAttribute('formmethod') ? submitter.formMethod : formProperty(form, 'method');
        return target.toLowerCase() === '_self' && method !== 'dialog';
    };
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
}`;

export const SELECT_TRUSTED = String.raw`function(url, values) {
    if (window !== window.top || location.href !== url || !(this instanceof HTMLSelectElement) ||
        this.ownerDocument !== document || this.getRootNode() !== document || !this.isConnected ||
        this.matches(':disabled') || !Array.isArray(values) || values.length === 0 || values.length > 64 ||
        values.some(value => typeof value !== 'string') || !this.multiple && values.length !== 1) return false;
    const pending = new Set(values);
    if (pending.size !== values.length || this.options.length > 10000) return false;
    const selected = new Set();
    for (const option of this.options) {
        if (!option.matches(':disabled') && pending.delete(option.value)) selected.add(option);
    }
    if (pending.size) return false;
    this.selectedIndex = -1;
    for (const option of selected) option.selected = true;
    this.dispatchEvent(new Event('input', {bubbles:true}));
    this.dispatchEvent(new Event('change', {bubbles:true}));
    return true;
}
`;

export const SUBMIT_TRUSTED = String.raw`function(url, mode) {
    const autofilled = element => {
    try { if (element.matches(':autofill')) return true; } catch {}
    try { return element.matches(':-webkit-autofill'); } catch { return false; }
}
;
    const visible = element => element.isConnected &&
        element.ownerDocument === document && element.getRootNode() === document &&
        element.getClientRects().length > 0 &&
        element.checkVisibility({opacityProperty:true, visibilityProperty:true});
    const isField = element =>
        (element instanceof HTMLInputElement && ['text','email','password','tel','search','url','number'].includes(element.type) ||
         element instanceof HTMLTextAreaElement || element instanceof HTMLSelectElement) &&
        !element.matches(':disabled') && !element.readOnly && visible(element);
    const isSubmitter = element =>
        (element instanceof HTMLButtonElement || element instanceof HTMLInputElement) &&
        element.type === 'submit' && !element.matches(':disabled') && visible(element);
    const formProperty = (form, key) => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, key).get.call(form);
    const destination = (form, submitter) => {
        const override = submitter?.hasAttribute('formaction');
        const action = override ? submitter.formAction : formProperty(form, 'action');
        try {
            const url = new URL(action);
            return ['http:','https:'].includes(url.protocol) && !url.username && !url.password ? url : null;
        } catch { return null; }
    };
    const safeSubmitter = (form, submitter) => {
        if (!isSubmitter(submitter) || submitter.form !== form || destination(form, submitter)?.origin !== location.origin)
            return false;
        const target = (submitter.getAttribute('formtarget') ?? Element.prototype.getAttribute.call(form, 'target')) ||
            document.querySelector('base[target]')?.getAttribute('target') || '_self';
        const method = submitter.hasAttribute('formmethod') ? submitter.formMethod : formProperty(form, 'method');
        return target.toLowerCase() === '_self' && method !== 'dialog';
    };
    if (window !== window.top || location.href !== url || !isSubmitter(this)) return false;
    const form = this.form;
    if (!form || !safeSubmitter(form, this)) return false;
    if (mode === 'autofilled') {
        const controls = formProperty(form, 'elements');
        if (!Array.from({length: Math.min(controls.length, 256)}, (_, index) => controls[index])
            .some(field => field.form === form && isField(field) && autofilled(field) && field.value.length !== 0))
            return false;
    } else if (mode !== 'injected') {
        return false;
    }
    HTMLFormElement.prototype.requestSubmit.call(form, this);
    return true;
}`;
