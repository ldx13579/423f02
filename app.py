from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import secrets
import hmac
import hashlib

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(32)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///driving_school.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = '请先登录'

TIME_SLOTS = [
    ('08:00', '09:00'),
    ('09:00', '10:00'),
    ('10:00', '11:00'),
    ('11:00', '12:00'),
    ('14:00', '15:00'),
    ('15:00', '16:00'),
    ('16:00', '17:00'),
    ('17:00', '18:00'),
]

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    phone = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    coach_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    credit_score = db.Column(db.Integer, default=100)
    total_hours = db.Column(db.Float, default=0.0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    coach = db.relationship('User', remote_side=[id], backref='students')
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Schedule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    coach_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    date = db.Column(db.Date, nullable=False)
    time_slot = db.Column(db.String(20), nullable=False)
    is_available = db.Column(db.Boolean, default=True)
    is_holiday = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    coach = db.relationship('User', backref='schedules')
    booking = db.relationship('Booking', uselist=False, backref='schedule')

class Booking(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    schedule_id = db.Column(db.Integer, db.ForeignKey('schedule.id'), nullable=False)
    status = db.Column(db.String(20), default='pending')
    check_in_time = db.Column(db.DateTime)
    check_out_time = db.Column(db.DateTime)
    actual_hours = db.Column(db.Float, default=0.0)
    is_no_show = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    student = db.relationship('User', foreign_keys=[student_id], backref='bookings')

class Attendance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    booking_id = db.Column(db.Integer, db.ForeignKey('booking.id'), nullable=False)
    check_in_time = db.Column(db.DateTime)
    check_out_time = db.Column(db.DateTime)
    hours_earned = db.Column(db.Float, default=0.0)
    qr_code = db.Column(db.String(256))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    booking = db.relationship('Booking', backref='attendances')

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('login'))
            if current_user.role != role:
                flash('您没有权限访问此页面', 'danger')
                return redirect(url_for('index'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def generate_signature(booking_id):
    message = str(booking_id)
    signature = hmac.new(
        app.config['SECRET_KEY'].encode(),
        message.encode(),
        hashlib.sha256
    ).hexdigest()
    return signature

def verify_signature(booking_id, signature):
    expected_signature = generate_signature(booking_id)
    return hmac.compare_digest(expected_signature, signature)

def generate_qr_code_data(booking_id):
    signature = generate_signature(booking_id)
    return f"{booking_id}:{signature}"

def parse_qr_code_data(qr_data):
    try:
        booking_id_str, signature = qr_data.split(':', 1)
        booking_id = int(booking_id_str)
        return booking_id, signature
    except (ValueError, IndexError):
        return None, None

@app.route('/')
@login_required
def index():
    if current_user.role == 'student':
        return redirect(url_for('student_dashboard'))
    elif current_user.role == 'coach':
        return redirect(url_for('coach_dashboard'))
    elif current_user.role == 'admin':
        return redirect(url_for('admin_dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        phone = request.form.get('phone')
        password = request.form.get('password')
        role = request.form.get('role')
        
        user = User.query.filter_by(phone=phone, role=role).first()
        
        if user and user.check_password(password):
            login_user(user)
            next_page = request.args.get('next')
            return redirect(next_page or url_for('index'))
        else:
            flash('手机号、密码或角色不正确', 'danger')
    
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        phone = request.form.get('phone')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        name = request.form.get('name')
        
        if password != confirm_password:
            flash('两次输入的密码不一致', 'danger')
            return redirect(url_for('register'))
        
        existing_user = User.query.filter_by(phone=phone).first()
        if existing_user:
            flash('该手机号已被注册', 'danger')
            return redirect(url_for('register'))
        
        user = User(phone=phone, name=name, role='student')
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        
        flash('注册成功，请登录', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('已退出登录', 'info')
    return redirect(url_for('login'))

@app.route('/student/dashboard')
@login_required
@role_required('student')
def student_dashboard():
    today = datetime.now().date()
    
    upcoming_bookings = Booking.query.join(Schedule).filter(
        Booking.student_id == current_user.id,
        Booking.status.in_(['pending', 'confirmed', 'checked_in']),
        Schedule.date >= today
    ).order_by(Schedule.date, Schedule.time_slot).all()
    
    recent_attendances = Attendance.query.join(Booking).filter(
        Booking.student_id == current_user.id,
        Attendance.hours_earned > 0
    ).order_by(Attendance.created_at.desc()).limit(5).all()
    
    return render_template('student/dashboard.html',
                         upcoming_bookings=upcoming_bookings,
                         recent_attendances=recent_attendances,
                         total_hours=current_user.total_hours,
                         credit_score=current_user.credit_score)

@app.route('/student/bind-coach', methods=['GET', 'POST'])
@login_required
@role_required('student')
def bind_coach():
    if request.method == 'POST':
        coach_id = request.form.get('coach_id')
        coach = User.query.filter_by(id=coach_id, role='coach').first()
        
        if coach:
            current_user.coach_id = coach_id
            db.session.commit()
            flash(f'已成功绑定教练：{coach.name}', 'success')
            return redirect(url_for('bind_coach'))
        else:
            flash('无效的教练', 'danger')
    
    coaches = User.query.filter_by(role='coach').all()
    return render_template('student/bind_coach.html', 
                         coaches=coaches,
                         current_coach=current_user.coach)

@app.route('/student/book', methods=['GET', 'POST'])
@login_required
@role_required('student')
def book_lesson():
    if not current_user.coach_id:
        flash('请先绑定教练', 'warning')
        return redirect(url_for('bind_coach'))
    
    coach = current_user.coach
    today = datetime.now().date()
    
    if request.method == 'POST':
        date_str = request.form.get('date')
        time_slot = request.form.get('time_slot')
        
        if not date_str or not time_slot:
            flash('请选择日期和时段', 'danger')
            return redirect(url_for('book_lesson'))
        
        booking_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        
        if booking_date < today:
            flash('不能预约过去的日期', 'danger')
            return redirect(url_for('book_lesson'))
        
        schedule = Schedule.query.filter_by(
            coach_id=coach.id,
            date=booking_date,
            time_slot=time_slot,
            is_available=True,
            is_holiday=False
        ).first()
        
        if not schedule:
            flash('该时段已被预约或不可用', 'danger')
            return redirect(url_for('book_lesson'))
        
        existing_booking = Booking.query.filter_by(
            student_id=current_user.id,
            schedule_id=schedule.id
        ).first()
        
        if existing_booking:
            flash('您已经预约了该时段', 'warning')
            return redirect(url_for('book_lesson'))
        
        schedule.is_available = False
        booking = Booking(
            student_id=current_user.id,
            schedule_id=schedule.id,
            status='confirmed'
        )
        db.session.add(booking)
        db.session.commit()
        
        flash('预约成功！', 'success')
        return redirect(url_for('my_bookings'))
    
    available_dates = {}
    for i in range(14):
        check_date = today + timedelta(days=i)
        schedules = Schedule.query.filter_by(
            coach_id=coach.id,
            date=check_date,
            is_holiday=False
        ).all()
        
        slots_info = []
        for slot in TIME_SLOTS:
            slot_str = f"{slot[0]}-{slot[1]}"
            schedule = next((s for s in schedules if s.time_slot == slot_str), None)
            
            if schedule:
                status = 'available' if schedule.is_available else 'booked'
            else:
                status = 'not_set'
            
            slots_info.append({
                'time': slot_str,
                'status': status
            })
        
        available_dates[check_date] = slots_info
    
    return render_template('student/book_lesson.html',
                         coach=coach,
                         available_dates=available_dates,
                         time_slots=TIME_SLOTS)

@app.route('/student/bookings')
@login_required
@role_required('student')
def my_bookings():
    today = datetime.now().date()
    
    upcoming_bookings = Booking.query.join(Schedule).filter(
        Booking.student_id == current_user.id,
        Booking.status.in_(['confirmed', 'checked_in']),
        Schedule.date >= today
    ).order_by(Schedule.date, Schedule.time_slot).all()
    
    past_bookings = Booking.query.join(Schedule).filter(
        Booking.student_id == current_user.id,
        Booking.status.in_(['completed', 'cancelled', 'no_show']),
    ).order_by(Schedule.date.desc(), Schedule.time_slot.desc()).limit(20).all()
    
    return render_template('student/my_bookings.html',
                         upcoming_bookings=upcoming_bookings,
                         past_bookings=past_bookings)

@app.route('/student/cancel-booking/<int:booking_id>', methods=['POST'])
@login_required
@role_required('student')
def cancel_booking(booking_id):
    booking = Booking.query.get_or_404(booking_id)
    
    if booking.student_id != current_user.id:
        flash('您没有权限取消此预约', 'danger')
        return redirect(url_for('my_bookings'))
    
    if booking.status not in ['confirmed', 'pending']:
        flash('此预约无法取消', 'danger')
        return redirect(url_for('my_bookings'))
    
    now = datetime.now()
    schedule = booking.schedule
    booking_start_time = datetime.combine(schedule.date, datetime.strptime(schedule.time_slot.split('-')[0], '%H:%M').time())
    
    if now >= booking_start_time:
        flash('预约时间已过，无法取消预约。请联系您的教练处理。', 'danger')
        return redirect(url_for('my_bookings'))
    
    time_diff = booking_start_time - now
    
    if time_diff.total_seconds() < 2 * 3600:
        flash('课前2小时内不可取消预约', 'danger')
        return redirect(url_for('my_bookings'))
    
    schedule.is_available = True
    booking.status = 'cancelled'
    db.session.commit()
    
    flash('预约已取消', 'success')
    return redirect(url_for('my_bookings'))

@app.route('/student/check-in/<int:booking_id>')
@login_required
@role_required('student')
def check_in_page(booking_id):
    booking = Booking.query.get_or_404(booking_id)
    
    if booking.student_id != current_user.id:
        flash('您没有权限访问此页面', 'danger')
        return redirect(url_for('my_bookings'))
    
    schedule = booking.schedule
    now = datetime.now()
    booking_start = datetime.combine(schedule.date, datetime.strptime(schedule.time_slot.split('-')[0], '%H:%M').time())
    
    if abs((now - booking_start).total_seconds()) > 30 * 60:
        flash('只能在预约时间前后30分钟内签到', 'warning')
        return redirect(url_for('my_bookings'))
    
    qr_data = generate_qr_code_data(booking.id)
    
    return render_template('student/check_in.html',
                         booking=booking,
                         qr_data=qr_data)

@app.route('/api/check-in', methods=['POST'])
@login_required
def api_check_in():
    data = request.get_json()
    qr_code = data.get('qr_code')
    
    if not qr_code:
        return jsonify({'success': False, 'message': '无效的二维码'})
    
    booking_id, signature = parse_qr_code_data(qr_code)
    
    if booking_id is None or signature is None:
        return jsonify({'success': False, 'message': '二维码格式错误'})
    
    if not verify_signature(booking_id, signature):
        return jsonify({'success': False, 'message': '签名验证失败，二维码无效'})
    
    booking = Booking.query.filter_by(id=booking_id, status='confirmed').first()
    if not booking:
        return jsonify({'success': False, 'message': '未找到有效的预约或预约状态不正确'})
    
    now = datetime.now()
    attendance = Attendance.query.filter_by(booking_id=booking.id).first()
    
    if not attendance:
        attendance = Attendance(
            booking_id=booking.id,
            check_in_time=now,
            qr_code=qr_code
        )
        db.session.add(attendance)
        booking.status = 'checked_in'
        db.session.commit()
        return jsonify({
            'success': True,
            'message': '签到成功',
            'check_in_time': now.strftime('%H:%M'),
            'is_checked_in': True
        })
    elif attendance.check_in_time and not attendance.check_out_time:
        attendance.check_out_time = now
        time_diff = now - attendance.check_in_time
        hours = round(time_diff.total_seconds() / 3600, 2)
        attendance.hours_earned = hours
        
        booking.actual_hours = hours
        booking.status = 'completed'
        booking.check_in_time = attendance.check_in_time
        booking.check_out_time = now
        
        booking.student.total_hours += hours
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': '签退成功',
            'hours_earned': hours,
            'is_checked_out': True
        })
    
    return jsonify({'success': False, 'message': '无效的操作'})

@app.route('/coach/dashboard')
@login_required
@role_required('coach')
def coach_dashboard():
    today = datetime.now().date()
    
    today_bookings = Booking.query.join(Schedule).filter(
        Schedule.coach_id == current_user.id,
        Schedule.date == today,
        Booking.status.in_(['confirmed', 'checked_in'])
    ).order_by(Schedule.time_slot).all()
    
    total_students = User.query.filter_by(coach_id=current_user.id).count()
    
    upcoming_bookings = Booking.query.join(Schedule).filter(
        Schedule.coach_id == current_user.id,
        Schedule.date > today,
        Booking.status == 'confirmed'
    ).order_by(Schedule.date, Schedule.time_slot).limit(10).all()
    
    return render_template('coach/dashboard.html',
                         today_bookings=today_bookings,
                         total_students=total_students,
                         upcoming_bookings=upcoming_bookings)

@app.route('/coach/schedule', methods=['GET', 'POST'])
@login_required
@role_required('coach')
def coach_schedule():
    today = datetime.now().date()
    
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'set_available':
            date_str = request.form.get('date')
            time_slots = request.form.getlist('time_slots')
            
            if date_str and time_slots:
                schedule_date = datetime.strptime(date_str, '%Y-%m-%d').date()
                
                for slot in time_slots:
                    existing = Schedule.query.filter_by(
                        coach_id=current_user.id,
                        date=schedule_date,
                        time_slot=slot
                    ).first()
                    
                    if existing:
                        if not existing.booking:
                            existing.is_available = True
                            existing.is_holiday = False
                    else:
                        new_schedule = Schedule(
                            coach_id=current_user.id,
                            date=schedule_date,
                            time_slot=slot,
                            is_available=True
                        )
                        db.session.add(new_schedule)
                
                db.session.commit()
                flash('可约时段设置成功', 'success')
        
        elif action == 'set_holiday':
            date_str = request.form.get('holiday_date')
            
            if date_str:
                holiday_date = datetime.strptime(date_str, '%Y-%m-%d').date()
                
                if holiday_date < today:
                    flash('不能设置过去的日期为休息日', 'danger')
                else:
                    schedules = Schedule.query.filter_by(
                        coach_id=current_user.id,
                        date=holiday_date
                    ).all()
                    
                    can_set_holiday = True
                    for schedule in schedules:
                        if schedule.booking and schedule.booking.status in ['confirmed', 'checked_in']:
                            can_set_holiday = False
                            break
                    
                    if not can_set_holiday:
                        flash('该日期已有预约，无法设置为休息日', 'danger')
                    else:
                        for schedule in schedules:
                            schedule.is_holiday = True
                            schedule.is_available = False
                        
                        db.session.commit()
                        flash('已设置为休息日', 'success')
        
        elif action == 'batch_holiday':
            start_date_str = request.form.get('batch_start_date')
            end_date_str = request.form.get('batch_end_date')
            
            if start_date_str and end_date_str:
                start_date = datetime.strptime(start_date_str, '%Y-%m-%d').date()
                end_date = datetime.strptime(end_date_str, '%Y-%m-%d').date()
                
                if start_date > end_date:
                    flash('开始日期不能晚于结束日期', 'danger')
                elif start_date < today:
                    flash('不能设置过去的日期', 'danger')
                else:
                    all_schedules = Schedule.query.filter(
                        Schedule.coach_id == current_user.id,
                        Schedule.date >= start_date,
                        Schedule.date <= end_date
                    ).all()
                    
                    has_conflict = False
                    conflict_date = None
                    
                    for schedule in all_schedules:
                        if schedule.booking and schedule.booking.status in ['confirmed', 'checked_in']:
                            has_conflict = True
                            conflict_date = schedule.date
                            break
                    
                    if has_conflict:
                        flash(f'{conflict_date} 已有预约，无法批量设置', 'danger')
                    else:
                        Schedule.query.filter(
                            Schedule.coach_id == current_user.id,
                            Schedule.date >= start_date,
                            Schedule.date <= end_date
                        ).update({
                            'is_holiday': True,
                            'is_available': False
                        }, synchronize_session=False)
                        
                        db.session.commit()
                        flash(f'已将 {start_date_str} 至 {end_date_str} 设置为休息日', 'success')
        
        return redirect(url_for('coach_schedule'))
    
    schedule_data = {}
    for i in range(14):
        check_date = today + timedelta(days=i)
        schedules = Schedule.query.filter_by(
            coach_id=current_user.id,
            date=check_date
        ).all()
        
        slots_info = []
        for slot in TIME_SLOTS:
            slot_str = f"{slot[0]}-{slot[1]}"
            schedule = next((s for s in schedules if s.time_slot == slot_str), None)
            
            if schedule:
                if schedule.is_holiday:
                    status = 'holiday'
                elif schedule.is_available:
                    status = 'available'
                elif schedule.booking:
                    status = 'booked'
                else:
                    status = 'unavailable'
            else:
                status = 'not_set'
            
            slots_info.append({
                'time': slot_str,
                'status': status
            })
        
        schedule_data[check_date] = slots_info
    
    return render_template('coach/schedule.html',
                         schedule_data=schedule_data,
                         time_slots=TIME_SLOTS)

@app.route('/coach/students')
@login_required
@role_required('coach')
def coach_students():
    students = User.query.filter_by(coach_id=current_user.id).order_by(User.created_at.desc()).all()
    
    student_stats = []
    for student in students:
        completed_bookings = Booking.query.filter_by(
            student_id=student.id,
            status='completed'
        ).count()
        
        student_stats.append({
            'student': student,
            'completed_bookings': completed_bookings
        })
    
    return render_template('coach/students.html', student_stats=student_stats)

@app.route('/coach/bookings')
@login_required
@role_required('coach')
def coach_bookings():
    today = datetime.now().date()
    
    upcoming = Booking.query.join(Schedule).filter(
        Schedule.coach_id == current_user.id,
        Schedule.date >= today,
        Booking.status.in_(['confirmed', 'checked_in'])
    ).order_by(Schedule.date, Schedule.time_slot).all()
    
    past = Booking.query.join(Schedule).filter(
        Schedule.coach_id == current_user.id,
        Booking.status.in_(['completed', 'cancelled', 'no_show'])
    ).order_by(Schedule.date.desc(), Schedule.time_slot.desc()).limit(30).all()
    
    return render_template('coach/bookings.html', upcoming=upcoming, past=past)

@app.route('/coach/mark-no-show/<int:booking_id>', methods=['POST'])
@login_required
@role_required('coach')
def mark_no_show(booking_id):
    booking = Booking.query.get_or_404(booking_id)
    
    if booking.schedule.coach_id != current_user.id:
        flash('您没有权限操作此预约', 'danger')
        return redirect(url_for('coach_bookings'))
    
    if booking.status != 'confirmed':
        flash('此预约状态不允许标记为爽约', 'danger')
        return redirect(url_for('coach_bookings'))
    
    booking.status = 'no_show'
    booking.is_no_show = True
    booking.student.credit_score -= 10
    
    if booking.student.credit_score < 0:
        booking.student.credit_score = 0
    
    booking.schedule.is_available = True
    db.session.commit()
    
    flash(f'已标记为爽约，扣除信用分10分', 'warning')
    return redirect(url_for('coach_bookings'))

@app.route('/admin/dashboard')
@login_required
@role_required('admin')
def admin_dashboard():
    total_students = User.query.filter_by(role='student').count()
    total_coaches = User.query.filter_by(role='coach').count()
    today = datetime.now().date()
    
    today_bookings = Booking.query.join(Schedule).filter(
        Schedule.date == today,
        Booking.status.in_(['confirmed', 'checked_in', 'completed'])
    ).count()
    
    recent_bookings = Booking.query.join(Schedule).order_by(
        Booking.created_at.desc()
    ).limit(10).all()
    
    return render_template('admin/dashboard.html',
                         total_students=total_students,
                         total_coaches=total_coaches,
                         today_bookings=today_bookings,
                         recent_bookings=recent_bookings)

@app.route('/admin/students')
@login_required
@role_required('admin')
def admin_students():
    students = User.query.filter_by(role='student').order_by(User.created_at.desc()).all()
    coaches = User.query.filter_by(role='coach').all()
    return render_template('admin/students.html', students=students, coaches=coaches)

@app.route('/admin/assign-coach/<int:student_id>', methods=['POST'])
@login_required
@role_required('admin')
def assign_coach(student_id):
    student = User.query.get_or_404(student_id)
    coach_id = request.form.get('coach_id')
    
    if coach_id:
        coach = User.query.filter_by(id=coach_id, role='coach').first()
        if coach:
            student.coach_id = coach_id
            db.session.commit()
            flash(f'已为学员 {student.name} 分配教练 {coach.name}', 'success')
        else:
            flash('无效的教练', 'danger')
    
    return redirect(url_for('admin_students'))

@app.route('/admin/coaches')
@login_required
@role_required('admin')
def admin_coaches():
    coaches = User.query.filter_by(role='coach').order_by(User.created_at.desc()).all()
    
    coach_stats = []
    for coach in coaches:
        student_count = User.query.filter_by(coach_id=coach.id).count()
        coach_stats.append({
            'coach': coach,
            'student_count': student_count
        })
    
    return render_template('admin/coaches.html', coach_stats=coach_stats)

@app.route('/admin/add-coach', methods=['POST'])
@login_required
@role_required('admin')
def add_coach():
    phone = request.form.get('phone')
    name = request.form.get('name')
    password = request.form.get('password')
    
    if not phone or not name or not password:
        flash('请填写完整信息', 'danger')
        return redirect(url_for('admin_coaches'))
    
    existing = User.query.filter_by(phone=phone).first()
    if existing:
        flash('该手机号已被使用', 'danger')
        return redirect(url_for('admin_coaches'))
    
    coach = User(phone=phone, name=name, role='coach')
    coach.set_password(password)
    db.session.add(coach)
    db.session.commit()
    
    flash(f'教练 {name} 添加成功', 'success')
    return redirect(url_for('admin_coaches'))

@app.route('/admin/bookings')
@login_required
@role_required('admin')
def admin_bookings():
    today = datetime.now().date()
    
    upcoming = Booking.query.join(Schedule).filter(
        Schedule.date >= today,
        Booking.status.in_(['confirmed', 'checked_in'])
    ).order_by(Schedule.date, Schedule.time_slot).all()
    
    past = Booking.query.join(Schedule).filter(
        Booking.status.in_(['completed', 'cancelled', 'no_show'])
    ).order_by(Schedule.date.desc(), Schedule.time_slot.desc()).limit(50).all()
    
    return render_template('admin/bookings.html', upcoming=upcoming, past=past)

def init_db():
    with app.app_context():
        db.create_all()
        
        admin = User.query.filter_by(phone='admin', role='admin').first()
        if not admin:
            admin = User(
                phone='admin',
                name='系统管理员',
                role='admin'
            )
            admin.set_password('admin123')
            db.session.add(admin)
        
        coach1 = User.query.filter_by(phone='13800138001', role='coach').first()
        if not coach1:
            coach1 = User(
                phone='13800138001',
                name='张教练',
                role='coach'
            )
            coach1.set_password('123456')
            db.session.add(coach1)
        
        coach2 = User.query.filter_by(phone='13800138002', role='coach').first()
        if not coach2:
            coach2 = User(
                phone='13800138002',
                name='李教练',
                role='coach'
            )
            coach2.set_password('123456')
            db.session.add(coach2)
        
        db.session.commit()
        print('数据库初始化完成')
        print('管理员账号: admin / admin123')
        print('教练账号1: 13800138001 / 123456 (张教练)')
        print('教练账号2: 13800138002 / 123456 (李教练)')

if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
