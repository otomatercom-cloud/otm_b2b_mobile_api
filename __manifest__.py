{
    'name': 'Otomater B2B Marketing - Mobile API',
    'version': '19.0.1.1.10',
    'category': 'Productivity',
    'summary': 'REST/JSON API used by the Otomater B2B Field App (Flutter, Android & iOS)',
    'description': """
Otomater B2B Marketing - Mobile API
====================================
Thin bridge module - adds zero fields/logic to otm_b2b_marketing itself.

Exposes a small token-authenticated JSON API so a Flutter mobile app can:
- Log in (creates a long-lived device token, no Odoo session cookie needed)
- List today's / upcoming visit plans for the logged-in Marketing Executive
- Check in with real GPS coordinates captured by the phone itself (this is
  the actual fix for "location not recorded" - the phone's own GPS hardware
  is used instead of relying on a desktop browser's location prompt)
- Complete a visit: activity type, remarks, next follow-up, and contacts
  met (existing contacts from the institution's directory, or new ones
  added on the spot - saved back to that directory for next time)
- Search institutions, see High Priority ones, view the same Dashboard
  numbers shown in the backend

Every call runs as the actual logged-in user (through their token), so all
existing access rules (an Executive only sees their own institutions, a
Manager/Head sees the team) apply exactly as they do in the browser - this
module does not loosen or bypass any security rule.

Tokens can be revoked any time from B2B Marketing > Configuration > Mobile
App Sessions (e.g. when a phone is lost).
""",
    'author': 'Otomater',
    'company': 'Otomater',
    'website': 'https://otomater.com',
    'license': 'OPL-1',
    'depends': ['otm_b2b_marketing'],
    'data': [
        'security/ir.model.access.csv',
        'views/otm_b2b_mobile_token_views.xml',
        'views/otm_b2b_location_ping_views.xml',
        'views/otm_b2b_mobile_settings_views.xml',
        'data/cron.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
