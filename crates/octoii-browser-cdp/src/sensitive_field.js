element => element != null && (autofilled(element) || element.type === 'password' ||
    (element.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).some(token =>
        token === 'one-time-code' || token === 'current-password' ||
        token === 'new-password' || token.startsWith('cc-')))
