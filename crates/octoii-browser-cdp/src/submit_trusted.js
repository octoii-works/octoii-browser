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
