# -*- coding: utf-8 -*-
from odoo import api, fields, models, _
from odoo.exceptions import ValidationError


class OtmB2bMobileSettingsWizard(models.TransientModel):
    """Small settings screen (same pattern as the Telegram settings wizard,
    not res.config.settings - Rule 5) that stores the mobile-app rules in
    ir.config_parameter."""
    _name = 'otm.b2b.mobile.settings.wizard'
    _description = 'B2B Mobile App Settings'

    min_visit_minutes = fields.Integer(
        string='Visit: minimum minutes before Check Out', default=15,
        help='Executives can only check out of an institution visit after this many minutes. 0 = no limit.')
    min_seminar_minutes = fields.Integer(
        string='Seminar: minimum minutes before Check Out', default=30,
        help='Executives can only check out of a seminar after this many minutes. 0 = no limit.')

    @api.model
    def default_get(self, fields_list):
        res = super().default_get(fields_list)
        icp = self.env['ir.config_parameter'].sudo()
        res['min_visit_minutes'] = int(icp.get_param('otm_b2b.min_visit_minutes', 15) or 0)
        res['min_seminar_minutes'] = int(icp.get_param('otm_b2b.min_seminar_minutes', 30) or 0)
        return res

    @api.constrains('min_visit_minutes', 'min_seminar_minutes')
    def _check_minutes(self):
        for rec in self:
            if not (0 <= rec.min_visit_minutes <= 600 and 0 <= rec.min_seminar_minutes <= 600):
                raise ValidationError(_('Minutes must be between 0 and 600.'))

    def action_save(self):
        self.ensure_one()
        icp = self.env['ir.config_parameter'].sudo()
        icp.set_param('otm_b2b.min_visit_minutes', self.min_visit_minutes)
        icp.set_param('otm_b2b.min_seminar_minutes', self.min_seminar_minutes)
        return {'type': 'ir.actions.client', 'tag': 'display_notification', 'params': {
            'title': _('Saved'), 'message': _('Mobile app settings updated.'),
            'type': 'success', 'next': {'type': 'ir.actions.act_window_close'}}}
