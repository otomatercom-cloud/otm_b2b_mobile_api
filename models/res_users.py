# -*- coding: utf-8 -*-
from odoo import api, models


class ResUsers(models.Model):
    _inherit = 'res.users'

    def _revoke_mobile_tokens(self):
        self.env['otm.b2b.mobile.token'].sudo().search([('user_id', 'in', self.ids)]).unlink()

    def write(self, vals):
        res = super().write(vals)
        # password change, deactivation, or group change => log out every phone
        if 'password' in vals or vals.get('active') is False or 'group_ids' in vals:
            self._revoke_mobile_tokens()
        return res
