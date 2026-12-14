"""Theme-neutral, bounded ASCII cockpit over existing read-only summaries."""

def render(reader, site, status, width, height, help_visible, baseline,
           block_bytes, top_n, view):
    from presentation import safe, bar_chart, traffic_categories, top_hosts, savings_rows
    width, height = max(1, width), max(0, height)
    if not height:
        return []
    if view == 'auto':
        view = 'traffic' if reader.traffic.sources else 'gate'
    summary = reader.summary(site)
    gate = summary['counts']
    overview = reader.traffic.overview(site)
    counts, requests = overview['counts'], overview['requests']
    browser = counts['browser_like'] if requests else 'N/D'
    demo = getattr(reader, 'demo', False)
    marker = 'DEMO / DATI SINTETICI' if demo else 'READ ONLY'
    incomplete = bool(overview['issues'] or reader.warnings or any(
        value for key, value in reader.issues.items()
        if key not in ('outside_range', 'rotation_compression_seen')))
    coverage = 'UNKNOWN' + (' / INCOMPLETE' if incomplete else '')
    period = '%s..%s) Roma' % (reader.window.start.date(), reader.window.end.date())
    # Use the same Decimal calculation/availability contract as the full dump.
    savings = savings_rows(gate['blocked'], 0, baseline, block_bytes)[0]
    savings = savings.replace('MB RISPARMIATI / STIMA:', 'MB STIMA:')
    rows = []
    def fit(text, size):
        text = safe(text)
        return text[:size] if size < 2 else (text if len(text) <= size else text[:size-1] + '~')
    def add(text, style='normal'):
        rows.append((fit(text, width), style))
    def edge(title=''):
        if width < 4:
            add('-' * width)
        else:
            label = fit(' ' + title + ' ', width-4) if title else ''
            add('+-' + label + '-' * (width-3-len(label)) + '+', 'section')
    def line(text='', style='normal'):
        if width < 4:
            add(text, style)
        else:
            add('| ' + fit(text, width-4).ljust(width-4) + ' |', style)
    # Always reserve the last row for quit. Tiny terminals cannot show details.
    if height < 10 or width < 32:
        if help_visible:
            # Keep the synthetic/read-only marker and quit available even here.
            for text in (('DATI SINTETICI' if demo else marker), 'HELP',
                         'v: vista', 'n/p: sito', 't: periodo', 'r: refresh',
                         '?: chiudi'):
                add(text)
            return rows[:height-1] + [(fit('q quit ? help', width), 'section')]
        gate_view = view == 'gate'
        label = 'BLOCCHI' if gate_view else 'TRAFFICO'
        details = ('B %s | M %s' % (gate['blocked'], gate['would_block']), 'M: solo monitor') if gate_view else (
            'Browser %s STIMA' % browser, 'Non persone; HTTP %s' % (requests or 'N/D'))
        for text in (('DATI SINTETICI' if demo else marker), label + ' / IMMUTION',
                     coverage, *details, savings):
            add(text, 'metric' if text == savings else 'normal')
        # Spare tiny rows retain the scope of the displayed counters.
        if height >= 8:
            add('Sito: ' + site)
        if height >= 9 and width >= 30:
            add('Range %s..%s)' % (reader.window.start.date(), reader.window.end.date()))
        keys = 'q quit ? help'
        if width >= 21:
            keys += ' v vista'
        elif width >= 15:
            keys += ' v'
        return rows[:height-1] + [(fit(keys, width), 'section')]
    # The fixed site table needs 79 usable columns, including its frame.
    # Below that, use the compact deck rather than clipping HTTP values.
    if width < 79 or height < 24:
        if help_visible and height <= 14:
            edge('HELP / ' + ('DATI SINTETICI' if demo else marker))
            line(coverage, 'section')
            for text in ('HELP / READ ONLY', 'v: vista; n/p: sito', 't: periodo; r: refresh',
                         '?: chiudi; q: quit', 'N/D: non osservato'):
                line(text)
            while len(rows) < height - 2:
                line()
            edge()
            add('q quit ? help', 'section')
            return rows[:height]
        edge('COCKPIT / ' + ('BLOCCHI' if view == 'gate' else 'TRAFFICO'))
        line('BROWSER %s | HTTP %s' % (browser, requests or 'N/D'), 'metric')
        line('STIMA sessioni, NON persone')
        line('B %s | M %s consentite' % (gate['blocked'], gate['would_block']))
        edge('COPERTURA / ' + ('DATI SINTETICI' if demo else marker))
        line(coverage, 'section')
        line(period)
        line('Sito: ' + site + ' | N/D = non osservato')
        if help_visible:
            body = ['HELP / READ ONLY; n/p sito', '1/2/3/4 o t periodo', '? aiuto; r refresh; q quit']
        elif view == 'gate':
            ranked, other, other_hosts = top_hosts(summary, min(top_n, 1), site)
            if ranked:
                name, values = ranked[0]
                totals = ' B %s M %s' % (values['blocked'], values['would_block'])
                first_host = fit(name, max(0, width-4-len(totals))) + totals
            else:
                first_host = 'Nessun blocco osservato' if not gate['blocked'] else 'Nessun host in classifica'
            body = ['Host dichiarati, non verificati',
                    'Selftest esclusi B=%s M=%s' % (summary['tests']['blocked'], summary['tests']['would_block']),
                    first_host,
                    savings,
                    'Other %s host: B %s M %s' % (other_hosts, other['blocked'], other['would_block'])]
        else:
            body = ['Amb %s | Bot UA %s' % (counts['ambiguous'] if requests else 'N/D', counts['declared_bot'] if requests else 'N/D'),
                    'Selftest esclusi B=%s M=%s' % (summary['tests']['blocked'], summary['tests']['would_block']),
                    savings,
                    'Scanner %s | Interne %s' % (counts['scanner'] if requests else 'N/D', counts['internal'] if requests else 'N/D')]
        # Preserve the 14-row metrics deck; use the next spare row for health.
        show_status = height >= 15
        # Give both probe results a row when space permits; do not infer health.
        # Arbitrary/demo messages remain intact on one bounded row.
        status_rows = ['Stato: ' + status]
        if height >= 16 and status.startswith('immution=') and ' apache2=' in status:
            first, second = status.split(' apache2=', 1)
            status_rows = ['Stato: ' + first, 'apache2=' + second]
        for text in body[:max(0, height-10-(len(status_rows) if show_status else 0))]:
            line(text)
        if show_status:
            for text in status_rows:
                line(text, 'dim')
        while len(rows) < height-2:
            line()
        edge()
        add('q quit ? help v vista t periodo r refresh', 'section')
        return rows[:height]
    edge('IMMUTION COCKPIT / ' + marker)
    # 24-row baseline: full-width KPI deck and independent, scaled instruments.
    line('BROWSER %s STIMA | HTTP %s | TOTAL BLOCKED %s | TOTAL MONITOR %s' %
         (browser, requests or 'N/D', gate['blocked'], gate['would_block']), 'metric')
    line('Sessioni-browser != persone | monitor consentite | IP != bot', 'dim')
    edge('TRAFFICO / GRUPPI OSSERVATI' if view != 'gate' else 'BLOCCHI / CLAIMED HOST')
    inner = width-4
    left_width = (inner-3)//2
    right_width = inner-3-left_width
    if help_visible:
        left = ['HELP / READ ONLY', 'n/p o Tab: sito; 0: tutti', 'v: traffico / blocchi', '1 oggi; 2 ieri; 3 ultimi7', '4 settimana precedente; t ciclo', 'r refresh; ? chiudi; q quit', '--once / --export: dettagli']
        right = ['LIMITI / READ ONLY', 'STIMA browser, non persone', 'UA falsificabili; NAT unisce', 'N/D: nessun record utilizzabile', 'Gate != access log vhost', 'Prioris escluso dal traffico', 'Selftest esclusi dal gate']
    else:
        left = bar_chart(traffic_categories(overview), left_width, 'gruppi')
        ranked, other, other_hosts = top_hosts(summary, min(top_n, 3), site)
        right = bar_chart([(host, values['blocked']) for host, values in ranked] + [('Other', other['blocked'])], right_width, 'B records')
        right += ['Other %s hosts: B %s M %s' % (other_hosts, other['blocked'], other['would_block'])]
        right += [savings]
    if view == 'gate' and not help_visible:
        left, right = right, left
    # Compact scale headers leave the full symbol legend on its own row.
    if not help_visible:
        left[0] = left[0].split(' | +=')[0]
        right[0] = right[0].split(' | +=')[0]
    for i in range(7):
        line(fit(left[i] if i < len(left) else '', left_width).ljust(left_width) + ' | ' + fit(right[i] if i < len(right) else '', right_width))
    line('# = scala indicata; + = frazione; - = vuoto; N/D = non osservato', 'dim')
    detail = ','.join(sorted(overview['issue_counts']))
    if overview['issue_counts'].get('read_budget'):
        detail = '8 MiB prefisso; record recenti possibilmente esclusi'
    line(('Problemi: ' + detail) if detail else 'Gate != log vhost | claimed Host non verificato', 'dim')
    # Three glyph rows need three *additional* rows, never steal warnings/sites.
    digit_rows = savings_rows(gate['blocked'], inner, baseline, block_bytes)
    show_digits = height >= 27 and not help_visible and len(digit_rows) == 5
    if show_digits:
        for glyph in digit_rows[1:4]:
            line(glyph, 'metric')
    edge('SITI MAPPATI / ' + fit(site, width-25))
    if site != 'all':
        rows[-1] = (rows[-1][0], 'selected')
    # Give extra viewport columns to names without moving baseline metrics.
    # Keep the historical minimum at the baseline viewport.
    name_width = 28 + max(0, width - 79)
    site_format = '%-' + str(name_width) + 's %9s %8s %8s %8s'
    line(site_format % ('SITO', 'BROWSER', 'BOT/UA', 'AMBIGUI', 'HTTP'), 'section')
    sites = sorted(overview['sites'].items())
    slots = 3 + max(0, height-24) - (3 if show_digits else 0)
    visible = slots if len(sites) <= slots else slots-1
    for name, entry in sites[:visible]:
        c = entry['counts']
        values = (c['browser_like'], c['declared_bot'], c['ambiguous'], entry['requests']) if entry['requests'] else ('N/D',)*4
        line(site_format % (fit(name, name_width), *values))
    used = min(len(sites), visible)
    if len(sites) > visible:
        line('+ %s siti nascosti: n/p seleziona; --once tutti' % (len(sites)-visible)); used += 1
    for _ in range(slots-used):
        line()
    edge('COPERTURA ' + coverage)
    line('Selftest esclusi B=%s M=%s | Prioris escluso traffico | N/D != zero' %
         (summary['tests']['blocked'], summary['tests']['would_block']))
    line('Range [' + period + ' | ' + reader.window.name)
    # Coverage is already labelled UNKNOWN above; reserve this row for probes.
    line('Stato: ' + status, 'dim')
    edge()
    add('q quit  n/p sito  0 tutti  v vista  1/2/3/4 periodo  ? help  r refresh', 'section')
    return rows[:height]
