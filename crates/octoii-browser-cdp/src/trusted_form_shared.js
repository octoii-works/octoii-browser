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
