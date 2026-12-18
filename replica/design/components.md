# Spectrum Security component library

Open [the gallery](index.html) locally. [Desktop](gallery-1366.png) and [mobile](gallery-390.png) show default states. All changes are in memory. No OAuth, live challenge, timed jobs or moderation calls. States below include integration requirements beyond the demo.

## Baseline

No reference screenshots were present in replica/screens. The source is [Spectrum Security CSS](../../apps/dashboard/app/style.css), including the former navy surfaces and mint accent, system sans, 16px body, 8px controls and 18px panels. The original 900px dashboard width remains unchanged. This gallery proposes a 1080px container, 64px header, no sidebar and two equal columns from 800px. Below that use one column. Discord owns native command rendering. Apply the interaction and wording rules there within platform constraints.

Six type steps run from 12/16 to 40/44. Use 14/20 for supporting copy, 16/24 for fields, 20/28 for section headings and 28/34 for mobile titles. Use 4px spacing increments, 16px grid gaps and 16–24px panel padding. Cards use card shadow, dialogs pop. Use 120ms for presses and 200ms for panels. Suppress motion with reduced motion enabled.

Use 40px desktop controls and 44px mobile actions. Every interactive element gets a 2px focus ring with 3px offset. Keep surrounding backgrounds dark. Disabled actions retain readable text. Show empty, loading and retry messages in the owning region. Native controls retain browser keyboard behavior. The gallery uses a text wordmark.

## Components

### Button

- Applies to S02, S05, S06, S07, S09, S10.
- Variants and states include primary, secondary, ghost case link, destructive.
- Use accent/on-accent, raised/text, danger/on-accent, md.
- Underline hover, press 1px, dashed disabled, retain label while busy. Use native buttons, Enter or Space, and prevent duplicate activation.

### Permission checklist

- Applies to S01, S06.
- Variants and states include ready, missing, blocked, failed.
- Use success, warning, danger, base.
- List each permission and remediation in text. Announce rescan results. Block execution until every required item passes.

### Challenge panel

- Applies to S02, S03.
- Variants and states include issued, pending, cooldown, rejected, expired, disabled, granting, granted.
- Use bg, md, warning, danger, success.
- Announce state changes politely. Keep the valid link during cooldown. Only allow restart after expiry. Show deadline warnings once, never tick aloud. Preserve the provider keyboard flow.

### Support reference

- Applies to S03, S10.
- Variants and states include available, unavailable, expired.
- Use mono, accent, bg.
- Selectable code with visible label. Only display for bound sessions. Leave restart guidance when unavailable. No ticket or session data.

### Server picker and sign-in

- Applies to S07, S09.
- Variants and states include loading, denied, no servers, selected.
- Use raised, text, border-input.
- Native labeled select with arrow navigation. Clear stale server data on switch. Explain owner requirement, offer retry after failure and keep sign-out reachable.

### Number field

- Applies to S09.
- Variants and states include pristine, edited, invalid, conflict, saved.
- Use raised, border-input, danger, base.
- Use numeric constraints, aria-invalid and described help. Focus first invalid field. On stale revision retain edits and offer reload before retry. Limits in gallery are examples.

### Checkbox

- Applies to S09.
- Variants and states include checked, unchecked, disabled.
- Use accent, text, sm.
- Native checkbox with clickable text. Space toggles. Preserve value on validation error. Explain disabled dependencies beside it.

### Incident table and filter

- Applies to S04, S08, S10.
- Variants and states include loading, empty, populated, stale, error.
- Use border, surface, text-muted, sm.
- Caption and column headers. Named case buttons open details. Announce filter outcome, retain stale data read-only and offer refresh. Wrap names on narrow screens.

### Status and feedback

- Applies to S01, S02, S03, S04, S05, S06, S07, S08, S09, S10.
- Variants and states include neutral, review, blocked, released, resolved.
- Use text-muted, warning, danger, success.
- Pair color with text. Persistent role=status for asynchronous results. Use alert only for urgent blocking errors. No automatic dismissal.

### Evidence and confirmation dialog

- Applies to S04, S05, S06, S09, S10.
- Variants and states include preview, pending, denied, failed, completed.
- Use surface, lg, pop, destructive danger.
- Show affected scope and role changes. Native labeled modal starts on Cancel. Tab stays inside, Escape dismisses, restore opener focus. Disable submit during pending work. On denial retain evidence and explain next steps.

### Restore disclosure

- Applies to S06.
- Variants and states include collapsed, expanded, blocked, ready, reconciled.
- Use surface, text, warning, base.
- Native details and summary. Enter or Space reveals the diff. Include unresolved blockers and separate release authority. Require confirmation for execution.

## Maintenance

Edit tokens.json and run `node generate.cjs` here. The optional Tailwind v3 extension reads JSON directly. Adjust content paths for the consuming app. Import tokens.css before gallery.css for standalone use. The latter styles global elements and belongs only in isolation. Recheck the [contrast report](contrast.txt) with the replica-design skill’s contrast.py after palette edits. Native operating system menus and third-party widgets need separate checks.