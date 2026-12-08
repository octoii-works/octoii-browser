function(url, values) {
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
