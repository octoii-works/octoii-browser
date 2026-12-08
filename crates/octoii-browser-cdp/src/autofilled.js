element => {
    try { if (element.matches(':autofill')) return true; } catch {}
    try { return element.matches(':-webkit-autofill'); } catch { return false; }
}
