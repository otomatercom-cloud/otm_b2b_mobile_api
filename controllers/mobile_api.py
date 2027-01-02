# -*- coding: utf-8 -*-
"""JSON REST API for the Otomater B2B Field App (Flutter).

Plain HTTP + JSON in/out (not Odoo's json-rpc envelope) so a mobile HTTP
client can call it directly. Auth is a bearer token (see
otm.b2b.mobile.token), sent as header 'X-Mobile-Token'. Every request
resolves to the real Odoo user and runs with request.env(user=...), so all
of otm_b2b_marketing's own access rules (Executive sees own institutions,
Manager/Head see the team) apply exactly as in the backend - nothing here
widens or bypasses security.
"""
import json
import logging
import time

from odoo import fields, http
from odoo.http import request
from odoo.addons.otm_b2b_marketing.models.otm_b2b_day_trip import (
    km_flag, CHECKOUT_KM_PARAM, MANUAL_KM_PARAM)

_logger = logging.getLogger(__name__)

# In-process brute-force throttle: 5 failed logins / 15 min per (login, ip).
_LOGIN_FAILS = {}
_MAX_FAILS, _WINDOW = 5, 900


class OtmB2bMobileApi(http.Controller):

    # ---------------------------------------------------------------
    # helpers
    # ---------------------------------------------------------------
    def _body(self):
        try:
            raw = request.httprequest.get_data()
            return json.loads(raw.decode('utf-8')) if raw else {}
        except Exception:
            return {}

    def _ok(self, data=None):
        return request.make_json_response({'success': True, 'data': data if data is not None else {}})

    def _err(self, message, status=400):
        return request.make_json_response({'success': False, 'error': message}, status=status)

    def _user(self, body):
        token = request.httprequest.headers.get('X-Mobile-Token') or body.get('token')
        if not token:
            return None
        return request.env['otm.b2b.mobile.token'].sudo()._lookup(str(token))

    def _env(self, user):
        """A real env for this user - so ir.rule scoping applies normally."""
        return request.env(user=user.id)

    def _institution_dict(self, inst):
        return {
            'id': inst.id,
            'name': inst.name,
            'address': ', '.join(filter(None, [inst.street, inst.street2, inst.city])),
            'location': inst.location or '',
            'phone': inst.phone or inst.principal_mobile or '',
            'principal_name': inst.principal_name or '',
            'principal_mobile': inst.principal_mobile or '',
            'latitude': inst.partner_latitude,
            'longitude': inst.partner_longitude,
            'is_high_priority': inst.is_high_priority,
            'status': inst.status,
            'tier': inst.tier_id.name or '',
        }

    def _contact_dict(self, c):
        return {'id': c.id, 'name': c.name, 'mobile': c.mobile or '', 'designation': c.designation or ''}

    def _find_or_create_contact(self, env, institution, name, mobile):
        Contact = env['otm.b2b.institution.contact'].sudo()
        domain = [('institution_id', '=', institution.id)]
        if mobile:
            existing = Contact.search(domain + [('mobile', '=', mobile)], limit=1)
            if existing:
                return existing
        if name:
            existing = Contact.search(domain + [('name', '=ilike', name)], limit=1)
            if existing:
                return existing
        return Contact.create({
            'institution_id': institution.id,
            'name': name or 'Unknown',
            'mobile': mobile or '',
        })

    # ---------------------------------------------------------------
    # auth
    # ---------------------------------------------------------------
    @http.route('/otm_b2b/mobile/login', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_login(self, **kw):
        body = self._body()
        # Never trust a client-supplied database: always use this server's own.
        if not request.db:
            return self._err('Server database is not configured. Set db_name/dbfilter in odoo.conf.', status=500)
        login = body.get('login')
        password = body.get('password')
        if not login or not password:
            return self._err('login and password are required')
        key = (str(login).lower(), request.httprequest.remote_addr)
        now = time.time()
        fails = [t for t in _LOGIN_FAILS.get(key, []) if now - t < _WINDOW]
        if len(fails) >= _MAX_FAILS:
            return self._err('Too many failed attempts. Try again in 15 minutes.', status=429)
        uid = False
        mfa_blocked = False
        try:
            # Odoo 19: credential dict, checked on res.users directly (no
            # cookie session is created at all).
            env0 = request.env(user=None, su=False)
            auth_info = env0['res.users'].authenticate(
                {'type': 'password', 'login': login, 'password': password},
                {'interactive': False, 'REMOTE_ADDR': request.httprequest.remote_addr})
            uid = auth_info['uid']
            if auth_info.get('mfa') != 'skip' and env0['res.users'].browse(uid)._mfa_url():
                mfa_blocked = True
        except Exception as e:
            if e.__class__.__name__ != 'AccessDenied':
                _logger.exception('Mobile login error')
            uid = False
        if mfa_blocked:
            return self._err('This account uses two-factor login, which the app does not support.', status=403)
        if not uid:
            fails.append(now)
            _LOGIN_FAILS[key] = fails
            return self._err('Invalid username or password', status=401)
        _LOGIN_FAILS.pop(key, None)
        # Only B2B Marketing users may get a token (no portal/other users).
        _u = request.env['res.users'].sudo().browse(uid)
        if not _u.has_group('otm_b2b_marketing.group_otm_b2b_marketing_executive'):
            return self._err('This account has no access to B2B Marketing.', status=403)

        user = request.env['res.users'].sudo().browse(uid)
        Token = request.env['otm.b2b.mobile.token'].sudo()
        Token._enforce_cap(user)
        token = Token._generate_token()
        Token.create({
            'user_id': user.id,
            'token': token,
            'device': (body.get('device') or '')[:250],
            'last_used': fields.Datetime.now(),
        })
        return self._ok({
            'token': token,
            'user_id': user.id,
            'name': user.name,
            'is_manager': user.has_group('otm_b2b_marketing.group_otm_b2b_marketing_manager'),
            'is_head': user.has_group('otm_b2b_marketing.group_otm_b2b_marketing_head'),
        })

    @http.route('/otm_b2b/mobile/logout', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_logout(self, **kw):
        body = self._body()
        token = request.httprequest.headers.get('X-Mobile-Token') or body.get('token')
        if token:
            request.env['otm.b2b.mobile.token'].sudo().search([('token', '=', token)]).unlink()
        return self._ok()

    # ---------------------------------------------------------------
    # dashboard / lists
    # ---------------------------------------------------------------
    @http.route('/otm_b2b/mobile/dashboard', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_dashboard(self, **kw):
        body = self._body()
        user = self._user(body or kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        data = env['otm.b2b.institution'].get_dashboard_data()
        return self._ok(data)

    @http.route('/otm_b2b/mobile/visits', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_visits(self, **kw):
        """?scope=today|upcoming|completed (default today)"""
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        Plan = env['otm.b2b.visit.plan']
        today = fields.Date.context_today(Plan)
        scope = kw.get('scope') or 'today'
        domain = [('user_id', '=', user.id), ('state', '!=', 'cancelled')]
        order = 'priority desc, expected_time asc'
        if scope == 'upcoming':
            domain += [('visit_date', '>', today), ('state', '!=', 'completed')]
        elif scope == 'completed':
            domain += [('state', '=', 'completed'),
                       ('visit_date', '>=', fields.Date.subtract(today, days=30))]
            order = 'visit_date desc, id desc'
        else:
            domain += [('visit_date', '=', today), ('state', '!=', 'completed')]
        plans = Plan.search(domain, order=order)
        visits = []
        for p in plans:
            inst = p.institution_id
            visits.append({
                'plan_id': p.id,
                'state': p.state,
                'priority': p.priority,
                'purpose': p.purpose or '',
                'visit_date': fields.Date.to_string(p.visit_date),
                'expected_time': p.expected_time,
                'visit_record_id': p.visit_record_id.id or False,
                'visit_purpose': p.visit_record_id.visit_purpose or '',
                'checkin_time': p.visit_record_id.checkin_time and fields.Datetime.to_string(p.visit_record_id.checkin_time) or None,
                'checkout_time': p.visit_record_id.checkout_time and fields.Datetime.to_string(p.visit_record_id.checkout_time) or None,
                'min_checkout_minutes': self._min_minutes(p.visit_record_id.visit_purpose or 'visit'),
                'institution': self._institution_dict(inst),
            })
        return self._ok({'today': fields.Date.to_string(today), 'visits': visits})

    @http.route('/otm_b2b/mobile/institutions', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_institutions(self, **kw):
        """?q=search+text&high_priority=1"""
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        domain = []
        q = kw.get('q')
        if q:
            domain += ['|', '|', ('name', 'ilike', q), ('city', 'ilike', q), ('location', 'ilike', q)]
        if kw.get('high_priority') in ('1', 'true', 'True'):
            domain += [('is_high_priority', '=', True)]
        institutions = env['otm.b2b.institution'].search(domain, limit=100, order='name')
        return self._ok({'institutions': [self._institution_dict(i) for i in institutions]})

    @http.route('/otm_b2b/mobile/institution/<int:institution_id>/contacts', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_institution_contacts(self, institution_id, **kw):
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        institution = env['otm.b2b.institution'].browse(institution_id)
        if not institution.exists():
            return self._err('Institution not found', status=404)
        contacts = institution.sudo().contact_ids.sorted('name')
        return self._ok({'contacts': [self._contact_dict(c) for c in contacts]})

    @http.route('/otm_b2b/mobile/activity_types', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_activity_types(self, **kw):
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        types = env['otm.b2b.activity.type'].search([])
        return self._ok({'activity_types': [{'id': t.id, 'name': t.name} for t in types]})

    # ---------------------------------------------------------------
    # check-in / complete
    # ---------------------------------------------------------------
    @http.route('/otm_b2b/mobile/visit/plan', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_visit_plan(self, **kw):
        """Create + confirm a visit plan for the logged-in user. Confirming
        fires the same Telegram 'visit planned' notification as the backend."""
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        inst = env['otm.b2b.institution'].browse(int(body.get('institution_id') or 0))
        if not inst.exists():
            return self._err('Select an institution.')
        try:
            vdate = fields.Date.to_date(body.get('visit_date'))
        except Exception:
            vdate = None
        if not vdate:
            return self._err('Select the visit date.')
        if vdate < fields.Date.context_today(env['otm.b2b.visit.plan']):
            return self._err('Visit date cannot be in the past.')
        priority = body.get('priority') if body.get('priority') in ('low', 'medium', 'high') else 'medium'
        try:
            t = float(body.get('expected_time') or 0)
        except (TypeError, ValueError):
            t = 0.0
        plan = env['otm.b2b.visit.plan'].create({
            'institution_id': inst.id,
            'user_id': user.id,
            'visit_date': vdate,
            'expected_time': t if 0 <= t < 24 else 0.0,
            'purpose': (body.get('purpose') or '')[:250],
            'priority': priority,
        })
        plan.action_confirm_plan()
        return self._ok({'plan_id': plan.id, 'state': plan.state})

    @http.route('/otm_b2b/mobile/visit/checkin', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_checkin(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        plan_id = body.get('plan_id')
        if not plan_id:
            return self._err('plan_id is required')
        plan = env['otm.b2b.visit.plan'].browse(int(plan_id))
        if not plan.exists():
            return self._err('Visit plan not found', status=404)
        lat, lng = body.get('latitude'), body.get('longitude')
        try:
            lat, lng = float(lat), float(lng)
        except (TypeError, ValueError):
            return self._err('Location is required to check in. Please enable GPS and try again.')
        if not (-90 <= lat <= 90 and -180 <= lng <= 180) or (lat == 0 and lng == 0):
            return self._err('Invalid GPS location. Please try again.')
        purpose = body.get('visit_purpose')
        if purpose not in ('visit', 'seminar'):
            return self._err('Select the purpose: Visit or Seminar.')
        photo = self._decode_photo(body.get('photo'))
        if not photo:
            return self._err('A live check-in photo is required.')
        ev, ev_err = self._event_time(body)
        if ev_err:
            return self._err(ev_err)
        if not plan.visit_record_id:
            plan.action_check_in(latitude=lat, longitude=lng, visit_purpose=purpose)
            plan.visit_record_id.write({'checkin_photo': photo})
            if ev:   # saved offline: keep the real check-in time
                plan.visit_record_id.write({'checkin_time': ev})
        visit = plan.visit_record_id
        try:
            with env.cr.savepoint():
                self._open_trip(env, user, create=True)   # today's trip appears in Odoo at once
        except Exception:
            _logger.exception('otm_b2b_mobile_api: auto day trip failed')
        return self._ok({
            'visit_record_id': visit.id,
            'visit_purpose': visit.visit_purpose or purpose,
            'checkin_time': visit.checkin_time and fields.Datetime.to_string(visit.checkin_time),
            'min_checkout_minutes': self._min_minutes(visit.visit_purpose or purpose),
        })

    @http.route('/otm_b2b/mobile/visit/checkout', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_checkout(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        visit = env['otm.b2b.visit.record'].browse(int(body.get('visit_record_id') or 0))
        if not visit.exists() and body.get('plan_id'):
            # saved offline before the check-in had reached the server: find it by plan
            plan0 = env['otm.b2b.visit.plan'].browse(int(body['plan_id']))
            if plan0.exists():
                visit = plan0.visit_record_id
        if not visit or not visit.exists():
            return self._err('Visit not found', status=404)
        ev, ev_err = self._event_time(body)
        if ev_err:
            return self._err(ev_err)
        try:
            lat = float(body.get('latitude'))
            lng = float(body.get('longitude'))
        except (TypeError, ValueError):
            lat = lng = None
        if not visit.checkout_time:
            minutes = self._min_minutes(visit.visit_purpose or 'visit')
            left = self._too_early(visit.checkin_time, minutes, now=ev)
            if left:
                return self._err('Check-out is allowed after %d minutes. %d minute(s) left.' % (minutes, left))
        # Check-out must never be blocked by a missing GPS fix; location is
        # only mandatory at check-in.
        visit.action_check_out(latitude=lat, longitude=lng, when=ev)
        km_info = {}
        late = bool(ev) and fields.Date.context_today(visit, ev) < fields.Date.context_today(visit)
        if late:
            km_info = {'km_error': 'Synced after the day ended - KM was not added automatically. Ask your manager to correct the trip.'}
        try:
            if late:
                raise StopIteration
            # Also record the college check-out on the executive's open day
            # trip (audit log + optional KM) so Odoo shows it. Never blocks.
            with env.cr.savepoint():
                trip = self._open_trip(env, user, create=True)
                plan = visit.visit_plan_id

                def _f(key):
                    try:
                        return float(body.get(key))
                    except (TypeError, ValueError):
                        return None
                # vehicle chosen in the app dialog applies to an auto-created, still-empty trip
                try:
                    vid = int(body.get('vehicle_type_id') or 0)
                except (TypeError, ValueError):
                    vid = 0
                if trip and vid and trip.state == 'in_progress' and trip.vehicle_type_id.id != vid:
                    trip.write({'vehicle_type_id': vid})   # rate follows the vehicle chosen at check-out
                if trip and plan:
                    mode = 'km' if body.get('entry_mode') == 'km' else 'meter'
                    res = trip._college_checkout(
                        plan, client_uuid=(str(body.get('client_uuid') or '')[:64] or None),
                        latitude=lat, longitude=lng, accuracy=_f('accuracy'), source='mobile_app',
                        submitter=user, entry_mode=mode, meter_reading=_f('meter_reading'), manual_km=_f('manual_km'))
                    km_info = {'trip_id': trip.id, 'km_saved': res.get('km_saved'), 'km_error': res.get('km_error')}
        except StopIteration:
            pass
        except Exception:
            _logger.exception('otm_b2b_mobile_api: trip check-out log failed')
        return self._ok(dict(km_info, **{
            'visit_record_id': visit.id,
            'checkin_time': visit.checkin_time and fields.Datetime.to_string(visit.checkin_time),
            'checkout_time': visit.checkout_time and fields.Datetime.to_string(visit.checkout_time),
        }))

    @http.route('/otm_b2b/mobile/visit/complete', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_complete(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)

        visit = None
        if body.get('visit_record_id'):
            visit = env['otm.b2b.visit.record'].browse(int(body['visit_record_id']))
        elif body.get('plan_id'):
            plan = env['otm.b2b.visit.plan'].browse(int(body['plan_id']))
            if not plan.exists():
                return self._err('Visit plan not found', status=404)
            if plan.visit_record_id:
                visit = plan.visit_record_id
            else:
                now = fields.Datetime.now()
                visit = env['otm.b2b.visit.record'].create({
                    'institution_id': plan.institution_id.id,
                    'visit_plan_id': plan.id,
                    'user_id': plan.user_id.id,
                    'visit_date': fields.Date.context_today(env['otm.b2b.visit.record']),
                    'company_id': plan.company_id.id,
                    'checkin_time': now,
                })
                plan.write({'visit_record_id': visit.id, 'state': 'in_progress'})
        if not visit or not visit.exists():
            return self._err('plan_id or visit_record_id is required')

        contact_ids = [int(x) for x in (body.get('contact_ids') or [])]
        for nc in (body.get('new_contacts') or []):
            c = self._find_or_create_contact(env, visit.institution_id, nc.get('name'), nc.get('mobile'))
            contact_ids.append(c.id)

        ev, ev_err = self._event_time(body)
        if ev_err:
            return self._err(ev_err)
        now = ev or fields.Datetime.now()
        vals = {
            'contact_ids': [(6, 0, list(set(contact_ids)))],
            'remarks': body.get('remarks') or '',
            'next_action': body.get('next_action') or '',
            'next_followup_date': body.get('next_followup_date') or False,
            'state': 'completed',
            'checkout_time': visit.checkout_time or now,
        }
        if body.get('activity_type_id'):
            vals['marketing_activity_type_id'] = int(body['activity_type_id'])
        if not visit.checkin_time:
            vals['checkin_time'] = now
        lat, lng = body.get('latitude'), body.get('longitude')
        if lat is not None and lng is not None and not visit.gps_latitude and not visit.gps_longitude:
            vals['gps_latitude'] = lat
            vals['gps_longitude'] = lng
        visit.write(vals)
        if visit.visit_plan_id and visit.visit_plan_id.state != 'completed':
            visit.visit_plan_id.write({'state': 'completed'})

        return self._ok({'visit_record_id': visit.id})

    # ---------------------------------------------------------------
    # seminars
    # ---------------------------------------------------------------
    @staticmethod
    def _min_minutes(kind):
        ICP = request.env['ir.config_parameter'].sudo()
        key, default = {'seminar': ('otm_b2b.min_seminar_minutes', 30)}.get(
            kind, ('otm_b2b.min_visit_minutes', 15))
        try:
            return int(ICP.get_param(key, default))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _event_time(body):
        """Original time of an entry saved offline on the phone (UTC). Returns
        (datetime|None, error|None). Future times are clamped to now."""
        from datetime import timedelta
        raw = body.get('event_time')
        if not raw:
            return None, None
        try:
            dt = fields.Datetime.to_datetime(str(raw).replace('T', ' ').replace('Z', '')[:19])
        except Exception:
            return None, None
        now = fields.Datetime.now()
        if not dt or dt > now:
            return now if dt else None, None
        if now - dt > timedelta(days=7):
            return None, 'This offline entry is older than 7 days. Please ask your manager to correct it in Odoo.'
        return dt, None

    @staticmethod
    def _too_early(checkin_time, minutes, now=None):
        """Return remaining whole minutes (ceil) if check-out is too early, else 0."""
        if not checkin_time or minutes <= 0:
            return 0
        elapsed = ((now or fields.Datetime.now()) - checkin_time).total_seconds()
        remaining = minutes * 60 - elapsed
        return int(-(-remaining // 60)) if remaining > 0 else 0

    @staticmethod
    def _decode_photo(b64):
        import base64
        if not b64 or not isinstance(b64, str):
            return None
        try:
            raw = base64.b64decode(b64.split(',')[-1], validate=False)
        except Exception:
            return None
        if len(raw) < 1000 or len(raw) > 8 * 1024 * 1024:
            return None
        return base64.b64encode(raw)

    def _seminar_dict(self, p):
        s = p.seminar_id
        return {
            'plan_id': p.id,
            'state': p.state,
            'seminar_date': fields.Date.to_string(p.seminar_date),
            'institution': self._institution_dict(p.institution_id),
            'seminar_id': s.id or False,
            'checkin_time': s.checkin_time and fields.Datetime.to_string(s.checkin_time) or None,
            'checkout_time': s.checkout_time and fields.Datetime.to_string(s.checkout_time) or None,
            'min_checkout_minutes': self._min_minutes('seminar'),
        }

    @http.route('/otm_b2b/mobile/seminars', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_seminars(self, **kw):
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        Plan = env['otm.b2b.seminar.plan']
        today = fields.Date.context_today(Plan)
        domain = [('user_id', '=', user.id), ('state', '!=', 'cancelled')]
        if (kw.get('scope') or 'today') == 'upcoming':
            domain += [('seminar_date', '>', today)]
        else:
            domain += [('seminar_date', '=', today)]
        plans = Plan.search(domain, order='seminar_date asc, id asc')
        return self._ok({'seminars': [self._seminar_dict(p) for p in plans]})

    @http.route('/otm_b2b/mobile/seminar/checkin', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_seminar_checkin(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        plan = env['otm.b2b.seminar.plan'].browse(int(body.get('plan_id') or 0))
        if not plan.exists():
            return self._err('Seminar plan not found', status=404)
        try:
            lat, lng = float(body.get('latitude')), float(body.get('longitude'))
        except (TypeError, ValueError):
            return self._err('Location is required to check in. Please enable GPS and try again.')
        if not (-90 <= lat <= 90 and -180 <= lng <= 180) or (lat == 0 and lng == 0):
            return self._err('Invalid GPS location. Please try again.')
        photo = self._decode_photo(body.get('photo'))
        if not photo:
            return self._err('A live check-in photo is required.')
        if not plan.seminar_id:
            plan.action_check_in(latitude=lat, longitude=lng)
            plan.seminar_id.write({'checkin_photo': photo})
        return self._ok(self._seminar_dict(plan))

    @http.route('/otm_b2b/mobile/seminar/checkout', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_seminar_checkout(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        seminar = env['otm.b2b.seminar'].browse(int(body.get('seminar_id') or 0))
        if not seminar.exists():
            return self._err('Seminar not found', status=404)
        try:
            lat, lng = float(body.get('latitude')), float(body.get('longitude'))
        except (TypeError, ValueError):
            lat = lng = None
        if not seminar.checkout_time:
            minutes = self._min_minutes('seminar')
            left = self._too_early(seminar.checkin_time, minutes)
            if left:
                return self._err('Check-out is allowed after %d minutes. %d minute(s) left.' % (minutes, left))
        seminar.action_check_out(latitude=lat, longitude=lng)
        return self._ok({
            'seminar_id': seminar.id,
            'checkout_time': seminar.checkout_time and fields.Datetime.to_string(seminar.checkout_time),
        })

    # ---------------------------------------------------------------
    # day trip (KM tracking)
    # ---------------------------------------------------------------
    def _trip_dict(self, trip):
        if not trip:
            return None
        return {
            'id': trip.id,
            'name': trip.name,
            'state': trip.state,
            'vehicle': trip.vehicle_type_id.name or '',
            'vehicle_type_id': trip.vehicle_type_id.id or False,
            'rate_per_km': trip.rate_per_km,
            'start_meter': trip.start_meter,
            'end_meter': trip.end_meter,
            'checkout_km_on': trip._km_flag('otm_b2b_marketing.enable_checkout_km_entry'),
            'manual_km_on': trip._km_flag('otm_b2b_marketing.allow_manual_km'),
            'total_km': trip.total_km,
            'amount': trip.amount,
            'stop_count': trip.stop_count,
            'lines': [{
                'type': l.line_type,
                'name': l.institution_id.name or l.location_name or '',
                'km': l.km,
                'meter_after': l.meter_after,
            } for l in trip.line_ids.sorted(key=lambda r: (r.sequence, r.id))],
        }

    @staticmethod
    def _leg_input(trip, body):
        """Meter reading OR manual km (meter not working). Returns (vals, error)."""
        def _f(key):
            try:
                return float(body.get(key))
            except (TypeError, ValueError):
                return None
        mode = 'km' if body.get('entry_mode') == 'km' else 'meter'
        meter, km = _f('meter_reading'), _f('manual_km')
        err = trip._leg_error(mode, meter, km)
        if err:
            return None, err
        if mode == 'km':
            return {'entry_mode': 'km', 'manual_km': km}, None
        return {'entry_mode': 'meter', 'meter_reading': meter}, None

    def _open_trip(self, env, user, create=False):
        """Today's running trip. Trips left open from earlier days are closed
        first (they must never swallow today's visits). With create=True a
        trip is opened automatically (manual-KM mode) - no 'Start Day' needed."""
        Trip = env['otm.b2b.day.trip']
        Trip._auto_close_stale(user)
        trip = Trip.search([('user_id', '=', user.id), ('state', '=', 'in_progress')], limit=1)
        if trip or not create:
            return trip
        if not (km_flag(env, CHECKOUT_KM_PARAM) and km_flag(env, MANUAL_KM_PARAM)):
            return trip
        Vehicle = env['otm.b2b.vehicle.type']
        last = Trip.search([('user_id', '=', user.id), ('vehicle_type_id', '!=', False)], limit=1)
        vehicle = last.vehicle_type_id or Vehicle.search([], limit=1)
        vals = {'user_id': user.id, 'start_meter': 0.0}
        if vehicle:
            vals['vehicle_type_id'] = vehicle.id
        return Trip.create(vals)

    @http.route('/otm_b2b/mobile/home', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_home(self, **kw):
        """Everything the app's home dashboard needs about TODAY in one call."""
        import pytz
        from datetime import datetime, time as dtime, timedelta
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        tz = pytz.timezone(user.tz or 'Asia/Kolkata')
        now_local = datetime.now(pytz.utc).astimezone(tz)
        d0 = tz.localize(datetime.combine(now_local.date(), dtime.min))
        start = d0.astimezone(pytz.utc).replace(tzinfo=None)
        end = start + timedelta(days=1)
        today = now_local.date()

        Rec = env['otm.b2b.visit.record']
        base = [('user_id', '=', user.id)]
        ins = Rec.search(base + [('checkin_time', '>=', start), ('checkin_time', '<', end)])
        outs = Rec.search(base + [('checkout_time', '>=', start), ('checkout_time', '<', end)])
        open_now = Rec.search(base + [('checkin_time', '!=', False), ('checkout_time', '=', False)],
                              order='checkin_time desc', limit=5)
        field_secs = sum((r.checkout_time - r.checkin_time).total_seconds()
                         for r in outs if r.checkin_time and r.checkout_time and r.checkout_time > r.checkin_time)
        Plan = env['otm.b2b.visit.plan']
        plans = Plan.search([('user_id', '=', user.id), ('visit_date', '=', today), ('state', '!=', 'cancelled')])
        Trip = env['otm.b2b.day.trip']
        trips = Trip.search([('user_id', '=', user.id)])
        t_today = trips.filtered(lambda t: t.trip_date == today)
        t_month = trips.filtered(lambda t: t.trip_date and t.trip_date >= today.replace(day=1))
        wallet = env['otm.b2b.km.wallet.txn']._balance(user)
        hour = now_local.hour
        return self._ok({
            'name': user.name,
            'greeting': 'Good morning' if hour < 12 else 'Good afternoon' if hour < 17 else 'Good evening',
            'date': now_local.strftime('%A, %d %b %Y'),
            'today': {
                'planned': len(plans),
                'completed': len(plans.filtered(lambda p: p.state == 'completed')),
                'checkins': len(ins),
                'checkouts': len(outs),
                'pending_checkout': len(open_now),
                'pending_names': [r.institution_id.name for r in open_now],
                'field_minutes': int(field_secs // 60),
                'km': round(sum(t_today.mapped('total_km')), 1),
                'amount': round(sum(t_today.mapped('amount')), 2),
                'trip_state': t_today[:1].state or ('in_progress' if trips.filtered(
                    lambda t: t.state == 'in_progress') else ''),
            },
            'month': {'km': round(sum(t_month.mapped('total_km')), 1),
                      'amount': round(sum(t_month.mapped('amount')), 2)},
            'wallet_balance': round(wallet, 2),
            'wallet_paid': round(sum(env['otm.b2b.km.wallet.txn'].search(
                [('user_id', '=', user.id), ('txn_type', '=', 'payout')]).mapped('amount')), 2),
            'pending_amount': round(sum(trips.filtered(lambda t: t.state == 'completed').mapped('amount')), 2),
        })

    @http.route('/otm_b2b/mobile/wallet', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_wallet(self, **kw):
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        Txn = env['otm.b2b.km.wallet.txn']
        txns = Txn.search([('user_id', '=', user.id)], limit=100)
        all_t = Txn.search([('user_id', '=', user.id)])
        credited = sum(all_t.filtered(lambda t: t.txn_type == 'credit').mapped('amount'))
        paid = sum(all_t.filtered(lambda t: t.txn_type == 'payout').mapped('amount'))
        reversed_ = sum(all_t.filtered(lambda t: t.txn_type == 'reversal').mapped('amount'))
        pending = sum(env['otm.b2b.day.trip'].search(
            [('user_id', '=', user.id), ('state', '=', 'completed')]).mapped('amount'))
        return self._ok({
            'balance': round(Txn._balance(user), 2),
            'credited': round(credited - reversed_, 2),
            'paid': round(paid, 2),
            'pending_approval': round(pending, 2),
            'transactions': [{
                'date': fields.Datetime.to_string(t.date), 'type': t.txn_type, 'amount': t.amount,
                'signed': t.signed_amount, 'note': t.note or '', 'reference': t.reference or '',
                'reversed': t.reversed,
            } for t in txns],
        })

    @http.route('/otm_b2b/mobile/travel/summary', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_travel_summary(self, **kw):
        """Own KM and travel amount: today / this month / all time (+ approved vs pending)."""
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        Trip = env['otm.b2b.day.trip']
        today = fields.Date.context_today(Trip)
        trips = Trip.search([('user_id', '=', user.id)])

        def agg(recs):
            return {'km': round(sum(recs.mapped('total_km')), 1), 'amount': round(sum(recs.mapped('amount')), 2),
                    'visits': sum(recs.mapped('visit_count'))}
        month_start = today.replace(day=1)
        return self._ok({
            'today': agg(trips.filtered(lambda t: t.trip_date == today)),
            'month': agg(trips.filtered(lambda t: t.trip_date and t.trip_date >= month_start)),
            'total': agg(trips),
            'approved_amount': round(sum(trips.filtered(lambda t: t.state == 'approved').mapped('amount')), 2),
            'pending_amount': round(sum(trips.filtered(lambda t: t.state == 'completed').mapped('amount')), 2),
            'open_trip': bool(trips.filtered(lambda t: t.state == 'in_progress')),
        })

    @http.route('/otm_b2b/mobile/trip/quick_finish', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_trip_quick_finish(self, **kw):
        """Conclude the day when no trip was started: enter today's total KM
        (+ vehicle). Creates a trip, counts today's completed visits and
        completes it in one step. Amount = KM x vehicle rate; approval stays manual."""
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        Trip = env['otm.b2b.day.trip']
        today = fields.Date.context_today(Trip)
        if not km_flag(env, MANUAL_KM_PARAM):
            return self._err('Manual KM entry is switched off. Use the Trip screen with meter readings.')
        # home_km = the LAST LEG (to home/office) only; the total is computed here.
        # total_km (legacy) = whole day's total.
        try:
            home_km = float(body['home_km']) if body.get('home_km') not in (None, '') else None
            km = float(body['total_km']) if body.get('total_km') not in (None, '') else None
        except (TypeError, ValueError):
            return self._err('Enter the KM for the last leg.')
        if home_km is None and km is None:
            return self._err('Enter the KM from the last college to your home / office.')
        if (home_km is not None and home_km < 0) or (km is not None and km < 0):
            return self._err('KM cannot be negative.')
        trip = self._open_trip(env, user)
        if trip and trip.start_meter and trip.line_ids.filtered(lambda l: l.km):
            return self._err('This trip uses meter readings. Use Return Home & Finish Day on the Trip screen.')
        if not trip:
            if Trip.search_count([('user_id', '=', user.id), ('trip_date', '=', today)]):
                done = Trip.search([('user_id', '=', user.id), ('trip_date', '=', today)], limit=1)
                return self._ok({'already': True, 'trip': self._trip_dict(done)})
            if (home_km if home_km is not None else km) <= 0:
                return self._err('Enter the KM travelled today.')
        vtypes = env['otm.b2b.vehicle.type']
        try:
            vehicle = vtypes.browse(int(body.get('vehicle_type_id') or 0)).exists()
        except (TypeError, ValueError):
            vehicle = vtypes
        if not vehicle and trip:
            vehicle = trip.vehicle_type_id
        if not vehicle and vtypes.search_count([]):
            return self._err('Choose the vehicle (Bike / Car).')
        with env.cr.savepoint():
            if not trip:
                vals = {'user_id': user.id, 'start_meter': 0.0}
                if vehicle:
                    vals['vehicle_type_id'] = vehicle.id
                trip = Trip.create(vals)
                plans = env['otm.b2b.visit.plan'].search([
                    ('user_id', '=', user.id), ('visit_date', '=', today), ('state', '=', 'completed')])
                for plan in plans:
                    trip._log('checkout', visit_plan_id=plan.id, institution_id=plan.institution_id.id,
                              visit_record_id=plan.visit_record_id.id or False, source='mobile_app',
                              submitted_by_id=user.id, note='Day concluded from app')
            elif vehicle and trip.vehicle_type_id != vehicle:
                trip.write({'vehicle_type_id': vehicle.id})
            # km = day's TOTAL; what is already recorded is not counted twice
            remaining = home_km if home_km is not None else km - trip.total_km
            if remaining < 0:
                return self._err("Total KM (%.1f) is less than the %.1f KM already recorded today."
                                 % (km, trip.total_km))
            trip._finish({'entry_mode': 'km', 'manual_km': remaining, 'source': 'mobile_app',
                          'submitted_by_id': user.id, 'location_name': 'Day concluded'})
        return self._ok({'trip': self._trip_dict(trip)})

    @http.route('/otm_b2b/mobile/trip/current', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_trip_current(self, **kw):
        user = self._user(kw)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        from odoo.addons.otm_b2b_marketing.models.otm_b2b_day_trip import CHECKOUT_KM_PARAM, km_flag
        return self._ok({'trip': self._trip_dict(self._open_trip(env, user)),
                         'checkout_km_on': km_flag(env, CHECKOUT_KM_PARAM),
                         'vehicle_types': [{'id': v.id, 'name': v.name, 'rate_per_km': v.rate_per_km}
                                           for v in env['otm.b2b.vehicle.type'].search([])]})

    @http.route('/otm_b2b/mobile/trip/start', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_trip_start(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        existing = self._open_trip(env, user)
        auto_empty = existing and not existing.start_meter and not existing.line_ids.filtered(lambda l: l.km)
        if existing and not auto_empty:
            return self._err('You already have a trip in progress.')
        if body.get('no_meter'):
            meter = 0.0  # meter not working: KM is entered directly at every stop
        else:
            try:
                meter = float(body.get('start_meter'))
            except (TypeError, ValueError):
                return self._err('Enter the starting meter reading.')
        if meter < 0:
            return self._err('Invalid meter reading.')
        vals = {'user_id': user.id, 'start_meter': meter}
        try:
            vehicle = env['otm.b2b.vehicle.type'].browse(int(body.get('vehicle_type_id') or 0)).exists()
        except (TypeError, ValueError):
            vehicle = env['otm.b2b.vehicle.type']
        if not vehicle and env['otm.b2b.vehicle.type'].search_count([]):
            return self._err('Choose the vehicle (Bike / Car).')
        if vehicle:
            vals['vehicle_type_id'] = vehicle.id
        if auto_empty:
            existing.write(vals)       # turn the auto-created trip into the meter trip
            trip = existing
        else:
            trip = env['otm.b2b.day.trip'].create(vals)
        return self._ok({'trip': self._trip_dict(trip)})

    @http.route('/otm_b2b/mobile/trip/stop', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_trip_stop(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        trip = self._open_trip(env, user)
        if not trip:
            return self._err('No trip in progress.')
        leg, err = self._leg_input(trip, body)
        if err:
            return self._err(err)
        vals = dict(leg, location_name=(body.get('location_name') or '').strip())
        plan_id = int(body.get('plan_id') or 0)
        if plan_id:
            plan = env['otm.b2b.visit.plan'].browse(plan_id)
            if plan.exists():
                vals.update(line_type='visit', visit_plan_id=plan.id, institution_id=plan.institution_id.id)
        else:
            vals['line_type'] = 'other'
            if not vals['location_name']:
                return self._err('Enter the location name.')
        trip._add_line(vals)
        return self._ok({'trip': self._trip_dict(trip)})

    @http.route('/otm_b2b/mobile/trip/finish', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_trip_finish(self, **kw):
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        trip = self._open_trip(env, user)
        if not trip:
            return self._err('No trip in progress.')
        leg, err = self._leg_input(trip, body)
        if err:
            return self._err(err)
        trip._finish(leg)
        return self._ok({'trip': self._trip_dict(trip)})

    # ---------------------------------------------------------------
    # live location tracking
    # ---------------------------------------------------------------
    @http.route('/otm_b2b/mobile/track/ping', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_track_ping(self, **kw):
        """Batch of {latitude, longitude, accuracy, recorded_at(UTC 'YYYY-MM-DD HH:MM:SS')}."""
        body = self._body()
        user = self._user(body)
        if not user:
            return self._err('Invalid or expired token', status=401)
        env = self._env(user)
        trip = self._open_trip(env, user)
        vals_list = []
        for pt in (body.get('points') or [])[:100]:
            try:
                lat, lng = float(pt['latitude']), float(pt['longitude'])
                when = fields.Datetime.to_datetime(pt.get('recorded_at')) or fields.Datetime.now()
            except (KeyError, TypeError, ValueError):
                continue
            if not (-90 <= lat <= 90 and -180 <= lng <= 180) or (lat == 0 and lng == 0):
                continue
            vals_list.append({
                'user_id': user.id, 'trip_id': trip.id or False, 'latitude': lat, 'longitude': lng,
                'accuracy': float(pt.get('accuracy') or 0), 'recorded_at': when,
            })
        if vals_list:
            request.env['otm.b2b.location.ping'].sudo().create(vals_list)
        return self._ok({'saved': len(vals_list)})
