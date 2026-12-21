const companyRoles = [['client', 'Client'], ['host', 'Host'], ['admin', 'Admin']];

export function renderCompanies(ui) {
  const { state, content, el, card, note, heading, split, grid, row, badge, details, input, field,
    button, select, action, when } = ui;
  const { email, companies, invitations, shares } = state.status;
  const roleLabel = role => companyRoles.find(([id]) => role === id)?.[1] || role;

  for (const invitation of invitations || []) {
    const answer = (kind, title) => action({ kind, company: invitation.id }, title,
      invitation.name + ' invited ' + email + ' as ' + roleLabel(invitation.role) + '.');
    content.appendChild(card('Company invitation', split(row(el('strong', '', invitation.name), badge(roleLabel(invitation.role))),
      row(button('Join company', () => answer('join', 'Join company?'), 'primary'),
        button('Decline', () => answer('decline', 'Decline invitation?'))))));
  }

  for (const company of companies || []) {
    const admin = company.role === 'admin';
    const members = company.members || [];
    const lastAdmin = admin && members.filter(m => m.role === 'admin' && !m.pending).length === 1;
    const change = (request, title, text) => action({ company: company.id, ...request }, title, text);
    const memberRows = members.map(member => {
      if (!admin || member.email === email) {
        return split(row(member.email, member.email === email && badge('You')), badge(roleLabel(member.role)));
      }
      if (member.pending) {
        return split(row(member.email, badge('Invited · ' + roleLabel(member.role))),
          button('Cancel invitation', () => change({ kind: 'remove', email: member.email }, 'Cancel invitation?',
            'Cancel the invitation for ' + member.email + ' to join ' + company.name + '?'), 'danger-ghost'));
      }
      const role = select(companyRoles, member.role);
      role.setAttribute('aria-label', 'Role for ' + member.email);
      return split(member.email, row(role,
        button('Save role', () => change({ kind: 'role', email: member.email, role: role.value },
          'Change role?', 'Set the role of ' + member.email + ' in ' + company.name + ' to ' + roleLabel(role.value) +
          (role.value === 'client' ? '? This revokes the shares they host.' : '?'))),
        button('Remove', () => change({ kind: 'remove', email: member.email }, 'Remove member?',
          'Remove ' + member.email + ' from ' + company.name + ' and revoke their shares?'), 'danger-ghost')));
    });
    const address = input('colleague@example.com', 'email', 320);
    const role = select(companyRoles);
    const invite = () => {
      const recipient = address.value.trim();
      if (!recipient || address.validity?.typeMismatch) throw new Error('Enter a valid email address.');
      return change({ kind: 'invite', email: recipient, role: role.value }, 'Invite to ' + company.name + '?',
        'Invite ' + recipient + ' as ' + roleLabel(role.value) + '.');
    };
    const otherShares = (shares || []).filter(s => s.company === company.id && s.device !== state.status.device &&
      !['expired', 'revoked'].includes(s.state));
    content.appendChild(card(null,
      split(row(heading(company.name), badge(roleLabel(company.role), 'brand')),
        !lastAdmin && button('Leave company', () => change({ kind: 'leave' }, 'Leave company?',
          'Leave ' + company.name + ' and revoke your shares in this company?'), 'danger-ghost')),
      note('Clients can receive tools. Hosts can also share tools. Admins can manage members and revoke any company share.'),
      ...memberRows,
      admin && grid(field('Member email', address), field('Company role', role)),
      admin && note('Ask the invitee to sign in to this server with that email and open Companies to join.'),
      admin && row(button('Invite member', invite, 'primary')),
      admin && otherShares.length > 0 && details('Other company shares', ...otherShares.map(s =>
        split(heading(s.title, s.host + ' → ' + s.recipient + ' · ' + s.state + ' · ' + when(s.expiresAt)),
          button('Revoke', () => action({ kind: 'revoke', share: s.id }, 'Revoke access?',
            'Revoke ' + s.title + ' shared by ' + s.host + ' with ' + s.recipient + '?'), 'danger-ghost'))))));
  }

  const name = input('Company name');
  const create = () => {
    if (!name.value.trim()) throw new Error('Enter a company name.');
    return action({ kind: 'create-company', name: name.value.trim() });
  };
  content.appendChild(card('Create company',
    note('You will be the first admin. To join an existing company, ask its admin to invite ' + email + ' and refresh this page.'),
    field('Company name', name), row(button('Create company', create, companies?.length ? '' : 'primary'))));
}
