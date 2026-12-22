const groupRoles = [['client', 'Client'], ['host', 'Host'], ['admin', 'Admin']];
const groupRole = role => groupRoles.find(([id]) => role === id)?.[1] || role;
const roleHelp = {
  client: 'Can use connections shared with them.',
  host: 'Can also share connections from their device.',
  admin: 'Can share connections, manage members and revoke any access in this group.',
};

export function renderGroups(ui) {
  const { state, groups, el, note, stack, badge, input, field, select, icon, action, ask, work, navigate } = ui;
  const { device, email, shares } = state.status;
  const companies = state.status.companies || [];
  const invitations = state.status.invitations || [];
  const group = state.group;
  const create = async () => {
    const name = input('e.g. Engineering');
    await ask('New group', stack(field('Group name', name),
      note('You’ll be the first admin. You can invite teammates after creating the group.')), 'Create group', name, {
      icon: 'users',
      validate() {
        const value = name.value.trim();
        if (!value) throw new Error('Enter a group name.');
        if (companies.some(c => c.name.toLowerCase() === value.toLowerCase())) throw new Error('Choose a different group name.');
      },
    });
    return action({ kind: 'create-company', name: name.value.trim(), device });
  };
  if (!group && !invitations.length) {
    groups.appendChild(el('section', 'gw-empty',
      el('span', 'gw-empty__icon gw-icon-tile--brand', icon('users')),
      el('h2', 'gw-empty__title', 'Create your first group'),
      el('p', 'gw-empty__text', 'Invite teammates and choose which connections each person can use. Credentials stay on the host device.'),
      ui.dialogButton('Create group', create, 'primary', 'plus')));
    return;
  }
  let picker;
  if (companies.length > 1) {
    const choices = companies.map(c => {
      const waiting = (shares || []).filter(s => s.company === c.id &&
        ((s.state === 'offered' && s.recipient === email && (!s.peer || s.peer === device)) ||
         (s.state === 'requested' && s.device === device))).length;
      return [c.id, c.name + (waiting ? ' · ' + waiting + ' waiting' : '')];
    });
    picker = select(choices, group.id);
    picker.setAttribute('aria-label', 'Group');
    picker.addEventListener('change', () => work(() => navigate(picker.value)));
  }
  const title = picker ? 'Groups' : group?.name || (invitations.length === 1 ? invitations[0].name : 'Group invitations');
  const canLeave = group && (group.role !== 'admin' ||
    group.members?.some(m => m.role === 'admin' && !m.pending && m.email !== email));
  const leave = async () => {
    await ask('Leave group?', note('Leave ' + group.name + ' and revoke all connections you share or receive in this group?'),
      'Leave group', null, { danger: true });
    return action({ kind: 'leave', company: group.id });
  };
  groups.appendChild(el('div', 'gw-toolbar', el('h2', 'gw-text-h2', title), picker,
    group && badge(groupRole(group.role), 'brand'),
    el('div', 'gw-toolbar__end', canLeave && ui.dialogButton('Leave group', leave, 'ghost'),
      ui.dialogButton('New group', create, '', 'plus'))));

  for (const invitation of invitations) {
    const { name, id, role } = invitation;
    const join = async () => {
      const disclosure = 'Admins and hosts can see your email and this device’s fingerprint to share connections with you.';
      await ask('Join ' + name + '?', note('Join as ' + groupRole(role) + '. ' + disclosure),
        'Join group', null, { icon: 'users' });
      return action({ kind: 'join', company: id, device });
    };
    const decline = async () => {
      await ask('Decline invitation?', note('Decline the invitation to ' + name + '?'), 'Decline invitation', null, { danger: true });
      return action({ kind: 'decline', company: id });
    };
    groups.appendChild(el('section', 'gw-card', el('header', 'gw-card__header',
      el('div', 'gw-card__heading', el('h3', 'gw-card__title', 'Invitation to ' + name),
        el('p', 'gw-card__description', 'Join as ' + groupRole(role) + ' · ' + roleHelp[role])),
      el('div', 'gw-card__actions', ui.dialogButton('Decline', decline, '', '', name),
        ui.dialogButton('Join group', join, 'primary', 'users', name)))));
  }
}

export function renderMembers(ui) {
  const { state, content, el, note, panel, row, stack, badge, avatar, accountRow, input, field, select, action, ask } = ui;
  const { email } = state.status;
  const group = state.group;
  const admin = group.role === 'admin';
  const members = group.members || [];
  const remove = async member => {
    const label = member.pending ? 'Cancel invitation' : 'Remove member';
    const text = member.pending ? 'Cancel the invitation for ' + member.email + ' to join ' + group.name + '?' :
      'Remove ' + member.email + ' from ' + group.name + ' and revoke all connections they share or receive in this group?';
    await ask(label + '?', note(text), label, null, { danger: true });
    return action({ kind: 'remove', company: group.id, email: member.email });
  };
  const manage = async member => {
    const role = select(groupRoles, member?.role);
    const help = note(roleHelp[role.value]);
    help.setAttribute('aria-live', 'polite');
    role.addEventListener('change', () => {
      const revokes = member && member.role !== 'client' && role.value === 'client';
      help.textContent = roleHelp[role.value] + (revokes ? ' This revokes all connections they share in this group.' : '');
    });
    const roleField = field('Role', role);
    if (member) {
      const result = await ask('Manage member', stack(note(member.email), roleField, help), 'Save role', role,
        { icon: 'user-round', extra: 'Remove member' });
      if (result === 'extra') return remove(member);
      if (member.role !== role.value) return action({ kind: 'role', company: group.id, email: member.email, role: role.value });
      return;
    }
    const address = input('teammate@example.com', 'email', 254);
    const recipient = () => address.value.trim().toLowerCase();
    await ask('Invite to ' + group.name, stack(field('Member email', address), roleField, help,
      note('GRAI will email the invitation. They can join in Connection sharing with this address.')), 'Send invitation', address, {
      icon: 'user-plus',
      validate() {
        if (!recipient() || address.validity?.typeMismatch) throw new Error('Enter a valid email address.');
        if (members.some(m => m.email === recipient())) throw new Error('This person already belongs to the group or has an invitation.');
      },
    });
    return action({ kind: 'invite', company: group.id, email: recipient(), role: role.value });
  };
  const rows = members.map(member => {
    const mine = member.email === email;
    const person = accountRow(avatar(member.email), row(el('strong', 'gw-text-ui', member.email),
      mine && badge('You', 'brand'), member.pending && badge('Invited', 'warning')));
    const resend = admin && !mine && member.pending && ui.button('Resend email',
      () => action({ kind: 'resend-invitation', company: group.id, email: member.email }), 'ghost', 'mail', member.email);
    const edit = admin && !mine && (member.pending ?
      ui.dialogButton('Cancel invitation', () => remove(member), 'danger-ghost', '', member.email) :
      ui.dialogButton('Manage', () => manage(member), '', '', member.email));
    return el('div', 'gw-toolbar', person, el('div', 'gw-toolbar__end', badge(groupRole(member.role)), resend, edit));
  });
  const ready = members.some(m => !m.pending && m.email !== email);
  const invite = admin && ui.dialogButton('Invite member', () => manage(), ready ? '' : 'primary', 'user-plus');
  content.appendChild(panel('Members', rows, invite, 'No members yet.'));
}
