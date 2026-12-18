import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../../core/motion/app_motion.dart';
import '../../../core/theme/app_theme.dart';

/// Facial state of the native mascot.
///
/// Blink and wink are transient overlays owned by [AssistantMascot]; callers
/// only select the durable personality state.
enum AssistantMascotMood { idle, happy, thinking }

enum _MascotGesture { none, blink, wink }

// Exact palette and geometry from the approved 48x48 mascot artwork.
const _faceNavy = Color(0xFF0A121A);
const _softBlue = Color(0xFFBAE6FD);
const _veryLightBlue = Color(0xFFE0F7FF);

@immutable
class _Quad {
  const _Quad(this.start, this.control, this.end);

  final Offset start;
  final Offset control;
  final Offset end;

  static _Quad lerp(_Quad a, _Quad b, double t) => _Quad(
    Offset.lerp(a.start, b.start, t)!,
    Offset.lerp(a.control, b.control, t)!,
    Offset.lerp(a.end, b.end, t)!,
  );
}

@immutable
class _EyeFace {
  const _EyeFace({
    required this.ovalCenter,
    required this.rimCenter,
    required this.ovalRx,
    required this.ovalRy,
    required this.rimRx,
    required this.rimRy,
    required this.dotCenter,
    required this.dotRadius,
    required this.open,
    required this.arc,
  });

  final Offset ovalCenter;
  final Offset rimCenter;
  final double ovalRx;
  final double ovalRy;
  final double rimRx;
  final double rimRy;
  final Offset dotCenter;
  final double dotRadius;

  /// 1 = open oval, 0 = closed arc. Intermediate values cross-fade exactly as
  /// the reference CSS opacity/geometry transitions do.
  final double open;
  final _Quad arc;

  static _EyeFace lerp(_EyeFace a, _EyeFace b, double t) => _EyeFace(
    ovalCenter: Offset.lerp(a.ovalCenter, b.ovalCenter, t)!,
    rimCenter: Offset.lerp(a.rimCenter, b.rimCenter, t)!,
    ovalRx: _lerp(a.ovalRx, b.ovalRx, t),
    ovalRy: _lerp(a.ovalRy, b.ovalRy, t),
    rimRx: _lerp(a.rimRx, b.rimRx, t),
    rimRy: _lerp(a.rimRy, b.rimRy, t),
    dotCenter: Offset.lerp(a.dotCenter, b.dotCenter, t)!,
    dotRadius: _lerp(a.dotRadius, b.dotRadius, t),
    open: _lerp(a.open, b.open, t),
    arc: _Quad.lerp(a.arc, b.arc, t),
  );

  /// Thinking gaze shifts the oval and dot fully, and the rim by 0.7, matching
  /// the reference JavaScript. The closed arc is unaffected.
  _EyeFace shifted(Offset gaze) => _EyeFace(
    ovalCenter: ovalCenter + gaze,
    rimCenter: rimCenter + gaze * 0.7,
    ovalRx: ovalRx,
    ovalRy: ovalRy,
    rimRx: rimRx,
    rimRy: rimRy,
    dotCenter: dotCenter + gaze,
    dotRadius: dotRadius,
    open: open,
    arc: arc,
  );
}

@immutable
class _Face {
  const _Face({required this.left, required this.right, required this.mouth});

  final _EyeFace left;
  final _EyeFace right;
  final _Quad mouth;

  static _Face lerp(_Face a, _Face b, double t) => _Face(
    left: _EyeFace.lerp(a.left, b.left, t),
    right: _EyeFace.lerp(a.right, b.right, t),
    mouth: _Quad.lerp(a.mouth, b.mouth, t),
  );

  _Face shifted(Offset gaze) =>
      _Face(left: left.shifted(gaze), right: right.shifted(gaze), mouth: mouth);
}

double _lerp(double a, double b, double t) => a + (b - a) * t;

_EyeFace _openEye({
  required Offset center,
  required double ovalRx,
  required double ovalRy,
  required double rimRx,
  required double rimRy,
  required Offset dot,
  required double dotRadius,
  required String closedPath,
}) => _EyeFace(
  ovalCenter: center,
  rimCenter: center,
  ovalRx: ovalRx,
  ovalRy: ovalRy,
  rimRx: rimRx,
  rimRy: rimRy,
  dotCenter: dot,
  dotRadius: dotRadius,
  open: 1,
  arc: _pathQuad(closedPath),
);

_EyeFace _closedEye({
  required Offset center,
  required double ovalRx,
  required double rimRx,
  required double rimRy,
  required Offset dot,
  required double dotRadius,
  required String closedPath,
}) => _EyeFace(
  ovalCenter: center,
  rimCenter: center,
  ovalRx: ovalRx,
  ovalRy: 0.8,
  rimRx: rimRx,
  rimRy: rimRy,
  dotCenter: dot,
  dotRadius: dotRadius,
  open: 0,
  arc: _pathQuad(closedPath),
);

_Quad _pathQuad(String path) {
  // The five paths in the reference artwork are all simple
  // "M x y Q cx cy ex ey" curves.
  final numbers = RegExp(r'-?\d+(?:\.\d+)?')
      .allMatches(path)
      .map((match) => double.parse(match.group(0)!))
      .toList(growable: false);
  return _Quad(
    Offset(numbers[0], numbers[1]),
    Offset(numbers[2], numbers[3]),
    Offset(numbers[4], numbers[5]),
  );
}

const _leftIdleOpen = 'M 13.6 21.0 Q 17.2 19.2 20.8 21.0';
const _rightIdleOpen = 'M 27.2 21.0 Q 30.8 19.2 34.4 21.0';
const _leftBlinkClosed = 'M 13.6 21.0 Q 17.2 22.3 20.8 21.0';
const _rightBlinkClosed = 'M 27.2 21.0 Q 30.8 22.3 34.4 21.0';
const _rightWinkClosed = 'M 27.2 21.0 Q 30.8 19.0 34.4 21.0';

final _Face _idleFace = _Face(
  left: _openEye(
    center: const Offset(17.2, 21.0),
    ovalRx: 3.4,
    ovalRy: 4.1,
    rimRx: 4.5,
    rimRy: 5.3,
    dot: const Offset(16.2, 19.6),
    dotRadius: 1.05,
    closedPath: _leftIdleOpen,
  ),
  right: _openEye(
    center: const Offset(30.8, 21.0),
    ovalRx: 3.4,
    ovalRy: 4.1,
    rimRx: 4.5,
    rimRy: 5.3,
    dot: const Offset(29.8, 19.6),
    dotRadius: 1.05,
    closedPath: _rightIdleOpen,
  ),
  mouth: _pathQuad('M 20.6 31.2 Q 24 33.6 27.4 31.2'),
);

final _Face _blinkFace = _Face(
  left: _closedEye(
    center: const Offset(17.2, 21.0),
    ovalRx: 3.4,
    rimRx: 4.5,
    rimRy: 1.4,
    dot: const Offset(16.2, 20.6),
    dotRadius: 0.4,
    closedPath: _leftBlinkClosed,
  ),
  right: _closedEye(
    center: const Offset(30.8, 21.0),
    ovalRx: 3.4,
    rimRx: 4.5,
    rimRy: 1.4,
    dot: const Offset(29.8, 20.6),
    dotRadius: 0.4,
    closedPath: _rightBlinkClosed,
  ),
  mouth: _pathQuad('M 20.6 31.2 Q 24 33.6 27.4 31.2'),
);

final _Face _winkFace = _Face(
  left: _openEye(
    center: const Offset(17.2, 20.9),
    ovalRx: 3.5,
    ovalRy: 4.2,
    rimRx: 4.6,
    rimRy: 5.4,
    dot: const Offset(16.2, 19.5),
    dotRadius: 1.05,
    closedPath: _leftIdleOpen,
  ),
  right: _closedEye(
    center: const Offset(30.8, 21.0),
    ovalRx: 3.4,
    rimRx: 4.5,
    rimRy: 1.4,
    dot: const Offset(29.8, 20.6),
    dotRadius: 0.4,
    closedPath: _rightWinkClosed,
  ),
  mouth: _pathQuad('M 20.2 31.2 Q 24 34.1 27.8 31.0'),
);

final _Face _happyFace = _Face(
  left: _openEye(
    center: const Offset(17.2, 20.7),
    ovalRx: 3.6,
    ovalRy: 4.3,
    rimRx: 4.7,
    rimRy: 5.5,
    dot: const Offset(16.2, 19.3),
    dotRadius: 1.1,
    closedPath: _leftIdleOpen,
  ),
  right: _openEye(
    center: const Offset(30.8, 20.7),
    ovalRx: 3.6,
    ovalRy: 4.3,
    rimRx: 4.7,
    rimRy: 5.5,
    dot: const Offset(29.8, 19.3),
    dotRadius: 1.1,
    closedPath: _rightIdleOpen,
  ),
  mouth: _pathQuad('M 19.2 30.8 Q 24 34.8 28.8 30.8'),
);

final _Face _thinkingFace = _Face(
  left: _openEye(
    center: const Offset(16.4, 20.2),
    ovalRx: 3.4,
    ovalRy: 4.0,
    rimRx: 4.5,
    rimRy: 5.2,
    dot: const Offset(15.5, 18.9),
    dotRadius: 1.0,
    closedPath: _leftIdleOpen,
  ),
  right: _openEye(
    center: const Offset(30.0, 20.2),
    ovalRx: 3.4,
    ovalRy: 4.0,
    rimRx: 4.5,
    rimRy: 5.2,
    dot: const Offset(29.1, 18.9),
    dotRadius: 1.0,
    closedPath: _rightIdleOpen,
  ),
  mouth: _pathQuad('M 21.0 31.5 Q 24 32.8 27.0 31.5'),
);

_Face _moodFace(AssistantMascotMood mood) => switch (mood) {
  AssistantMascotMood.idle => _idleFace,
  AssistantMascotMood.happy => _happyFace,
  AssistantMascotMood.thinking => _thinkingFace,
};

/// Renders the approved mascot face with Flutter vector drawing.
///
/// Geometry, colors, blink/wink shapes, thinking gaze, and timing all come from
/// the approved 48x48 prototype. It never embeds an image, WebView, or asset.
class AssistantMascot extends StatefulWidget {
  const AssistantMascot({
    super.key,
    this.size = 46,
    this.mood = AssistantMascotMood.idle,
    this.autoAnimate = true,
  });

  final double size;
  final AssistantMascotMood mood;
  final bool autoAnimate;

  @override
  State<AssistantMascot> createState() => _AssistantMascotState();
}

class _AssistantMascotState extends State<AssistantMascot>
    with TickerProviderStateMixin, WidgetsBindingObserver {
  static const _gazeSequence = <Offset>[
    Offset(-0.9, -0.8),
    Offset(0.9, -0.6),
    Offset(-0.5, 0.4),
    Offset.zero,
  ];

  final _random = math.Random();

  late final AnimationController _morph = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 340),
    value: 1,
  );
  late final AnimationController _gaze = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 340),
    value: 1,
  );
  late final AnimationController _gesture = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 190),
  );

  late _Face _baseFrom = _moodFace(widget.mood);
  late _Face _baseTo = _baseFrom;
  _MascotGesture _activeGesture = _MascotGesture.none;
  late _Face _gestureFrom = _baseTo;
  late _Face _gestureFace = _blinkFace;

  Offset _gazeFrom = Offset.zero;
  Offset _gazeTo = Offset.zero;
  int _gazeStep = 0;

  Timer? _blinkTimer;
  Timer? _gazeTimer;
  bool _motionRunning = false;
  bool _lifecycleActive = true;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _gesture.addStatusListener(_onGestureStatus);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncMotion();
  }

  @override
  void didUpdateWidget(AssistantMascot oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.mood != oldWidget.mood) {
      _changeMood();
    }
    if (widget.autoAnimate != oldWidget.autoAnimate) {
      if (widget.autoAnimate) {
        _scheduleBlink();
      } else {
        _blinkTimer?.cancel();
        _blinkTimer = null;
      }
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _lifecycleActive = state == AppLifecycleState.resumed;
    _syncMotion();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _blinkTimer?.cancel();
    _gazeTimer?.cancel();
    _gesture.removeStatusListener(_onGestureStatus);
    _morph.dispose();
    _gaze.dispose();
    _gesture.dispose();
    super.dispose();
  }

  void _syncMotion() {
    final shouldRun = AppMotion.enabled(context) && _lifecycleActive;
    if (shouldRun == _motionRunning) return;
    _motionRunning = shouldRun;

    if (shouldRun) {
      _scheduleBlink();
      _restartGazeLoop();
      return;
    }

    _blinkTimer?.cancel();
    _blinkTimer = null;
    _gazeTimer?.cancel();
    _gazeTimer = null;
    _snapGaze(Offset.zero);
  }

  void _changeMood() {
    _baseFrom = _currentBaseFace();
    _baseTo = _moodFace(widget.mood);
    if (_motionRunning) {
      _morph.forward(from: 0);
    } else {
      _morph.value = 1;
    }
    _restartGazeLoop();
    _scheduleBlink();
  }

  _Face _currentBaseFace() => _Face.lerp(
    _baseFrom,
    _baseTo,
    Curves.easeOutCubic.transform(_morph.value),
  );

  Offset _currentGaze() => Offset.lerp(
    _gazeFrom,
    _gazeTo,
    Curves.easeOutCubic.transform(_gaze.value),
  )!;

  void _snapGaze(Offset target) {
    _gazeFrom = target;
    _gazeTo = target;
    _gaze.value = 1;
  }

  void _moveGaze(Offset target) {
    if (!_motionRunning) {
      _snapGaze(target);
      return;
    }
    _gazeFrom = _currentGaze();
    _gazeTo = target;
    _gaze.forward(from: 0);
  }

  void _restartGazeLoop() {
    _gazeTimer?.cancel();
    _gazeTimer = null;

    if (widget.mood != AssistantMascotMood.thinking) {
      _moveGaze(Offset.zero);
      return;
    }
    if (!_motionRunning) {
      _snapGaze(Offset.zero);
      return;
    }

    _gazeStep = 0;
    _gazeTimer = Timer.periodic(const Duration(milliseconds: 900), (_) {
      if (!mounted || widget.mood != AssistantMascotMood.thinking) return;
      final next = _gazeSequence[_gazeStep % _gazeSequence.length];
      _gazeStep += 1;
      _moveGaze(next);
    });
  }

  void _scheduleBlink() {
    _blinkTimer?.cancel();
    _blinkTimer = null;
    final canBlink =
        _motionRunning &&
        widget.autoAnimate &&
        (widget.mood == AssistantMascotMood.idle ||
            widget.mood == AssistantMascotMood.happy);
    if (!canBlink) return;

    final delay = 2800 + _random.nextInt(2601);
    _blinkTimer = Timer(Duration(milliseconds: delay), () {
      if (!mounted || !_motionRunning || !widget.autoAnimate) return;
      if (widget.mood != AssistantMascotMood.idle &&
          widget.mood != AssistantMascotMood.happy) {
        return;
      }
      if (_activeGesture != _MascotGesture.none) {
        _scheduleBlink();
        return;
      }
      final wink = _random.nextDouble() < 0.20;
      _triggerGesture(wink ? _MascotGesture.wink : _MascotGesture.blink);
      _scheduleBlink();
    });
  }

  void _triggerGesture(_MascotGesture gesture) {
    _gestureFrom = _currentBaseFace();
    _gestureFace = gesture == _MascotGesture.wink ? _winkFace : _blinkFace;
    _activeGesture = gesture;
    _gesture.duration = Duration(
      milliseconds: gesture == _MascotGesture.wink ? 520 : 190,
    );
    _gesture.forward(from: 0);
  }

  void _onGestureStatus(AnimationStatus status) {
    if (status == AnimationStatus.completed &&
        _activeGesture != _MascotGesture.none) {
      setState(() => _activeGesture = _MascotGesture.none);
    }
  }

  double _gestureEnvelope(double value) {
    const ramp = 0.34;
    if (value < ramp) {
      return Curves.easeOutCubic.transform(value / ramp);
    }
    if (value > 1 - ramp) {
      return 1 - Curves.easeInCubic.transform((value - (1 - ramp)) / ramp);
    }
    return 1;
  }

  _Face _paintedFace() {
    final base = _currentBaseFace();
    if (_activeGesture == _MascotGesture.none) {
      return base.shifted(_currentGaze());
    }
    final amount = _gestureEnvelope(_gesture.value);
    final gesture = _Face.lerp(_gestureFrom, _gestureFace, amount);
    return gesture.shifted(_currentGaze());
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: Listenable.merge([_morph, _gesture, _gaze]),
      builder: (context, _) => CustomPaint(
        size: Size.square(widget.size),
        painter: _MascotFacePainter(_paintedFace()),
      ),
    );
  }
}

class _MascotFacePainter extends CustomPainter {
  const _MascotFacePainter(this.face);

  final _Face face;

  @override
  void paint(Canvas canvas, Size size) {
    final scale = math.min(size.width, size.height) / 48;
    canvas.save();
    canvas.translate(
      (size.width - 48 * scale) / 2,
      (size.height - 48 * scale) / 2,
    );
    canvas.scale(scale);

    _paintEye(canvas, face.left);
    _paintEye(canvas, face.right);
    _paintQuad(
      canvas,
      face.mouth,
      Paint()
        ..color = _faceNavy
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.95
        ..strokeCap = StrokeCap.round,
    );

    canvas.restore();
  }

  void _paintEye(Canvas canvas, _EyeFace eye) {
    final open = eye.open.clamp(0.0, 1.0).toDouble();
    if (open > 0.001) {
      final rim = Paint()
        ..color = _softBlue.withValues(alpha: 0.55 * open)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.1;
      canvas.drawOval(
        Rect.fromCenter(
          center: eye.rimCenter,
          width: eye.rimRx * 2,
          height: eye.rimRy * 2,
        ),
        rim,
      );

      final oval = Paint()..color = _faceNavy.withValues(alpha: open);
      canvas.drawOval(
        Rect.fromCenter(
          center: eye.ovalCenter,
          width: eye.ovalRx * 2,
          height: eye.ovalRy * 2,
        ),
        oval,
      );

      final dot = Paint()..color = _veryLightBlue.withValues(alpha: 0.9 * open);
      canvas.drawCircle(eye.dotCenter, eye.dotRadius, dot);
    }

    final closed = (1 - open).clamp(0.0, 1.0).toDouble();
    if (closed > 0.001) {
      _paintQuad(
        canvas,
        eye.arc,
        Paint()
          ..color = _faceNavy.withValues(alpha: closed)
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2
          ..strokeCap = StrokeCap.round,
      );
    }
  }

  void _paintQuad(Canvas canvas, _Quad quad, Paint paint) {
    final path = Path()
      ..moveTo(quad.start.dx, quad.start.dy)
      ..quadraticBezierTo(
        quad.control.dx,
        quad.control.dy,
        quad.end.dx,
        quad.end.dy,
      );
    canvas.drawPath(path, paint);
  }

  @override
  bool shouldRepaint(_MascotFacePainter oldDelegate) => true;
}

/// Small circular identity badge used only inside the assistant sheet header.
class AssistantMascotBadge extends StatelessWidget {
  const AssistantMascotBadge({
    super.key,
    this.size = 32,
    this.mood = AssistantMascotMood.idle,
  });

  final double size;
  final AssistantMascotMood mood;

  @override
  Widget build(BuildContext context) {
    return ExcludeSemantics(
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(
          color: _veryLightBlue,
          shape: BoxShape.circle,
          border: Border.all(color: _softBlue),
        ),
        alignment: Alignment.center,
        child: AssistantMascot(size: size * 0.78, mood: mood),
      ),
    );
  }
}

/// The 64 px floating entry point. The face is native; drift and breathing are
/// deliberately subtle and stop under reduced motion or when inactive.
class AssistantMascotButton extends StatefulWidget {
  const AssistantMascotButton({super.key, required this.onTap, this.size = 64});

  final VoidCallback onTap;
  final double size;

  @override
  State<AssistantMascotButton> createState() => _AssistantMascotButtonState();
}

class _AssistantMascotButtonState extends State<AssistantMascotButton>
    with TickerProviderStateMixin, WidgetsBindingObserver {
  late final AnimationController _drift = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 5400),
  );
  late final AnimationController _breath = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 4200),
  );

  Timer? _happyTimer;
  bool _motionRunning = false;
  bool _lifecycleActive = true;
  bool _pressed = false;
  bool _hovered = false;
  AssistantMascotMood _mood = AssistantMascotMood.idle;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncMotion();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _lifecycleActive = state == AppLifecycleState.resumed;
    _syncMotion();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _happyTimer?.cancel();
    _drift.dispose();
    _breath.dispose();
    super.dispose();
  }

  void _syncMotion() {
    final shouldRun = AppMotion.enabled(context) && _lifecycleActive;
    if (shouldRun == _motionRunning) return;
    _motionRunning = shouldRun;
    if (shouldRun) {
      _drift.repeat();
      _breath.repeat();
    } else {
      _drift.stop();
      _breath.stop();
      _drift.value = 0;
      _breath.value = 0;
    }
  }

  void _tap() {
    _happyTimer?.cancel();
    setState(() => _mood = AssistantMascotMood.happy);
    _happyTimer = Timer(const Duration(milliseconds: 950), () {
      if (mounted) setState(() => _mood = AssistantMascotMood.idle);
    });
    widget.onTap();
  }

  @override
  Widget build(BuildContext context) {
    final faceSize = widget.size * 0.72;
    return Semantics(
      button: true,
      label: 'Open AI Assistant',
      child: Tooltip(
        message: 'AI Assistant',
        excludeFromSemantics: true,
        child: MouseRegion(
          onEnter: (_) => setState(() => _hovered = true),
          onExit: (_) => setState(() => _hovered = false),
          child: GestureDetector(
            onTapDown: (_) => setState(() => _pressed = true),
            onTapUp: (_) => setState(() => _pressed = false),
            onTapCancel: () => setState(() => _pressed = false),
            onTap: _tap,
            child: AnimatedBuilder(
              animation: Listenable.merge([_drift, _breath]),
              builder: (context, child) {
                final drift = -2.5 * math.sin(_drift.value * math.pi * 2);
                final breath =
                    1 + 0.012 * math.sin(_breath.value * math.pi * 2);
                final press = _pressed ? 0.96 : 1.0;
                return Transform.translate(
                  offset: Offset(0, drift),
                  child: Transform.scale(scale: breath * press, child: child),
                );
              },
              child: AnimatedContainer(
                duration: const Duration(milliseconds: 180),
                curve: Curves.easeOut,
                width: widget.size,
                height: widget.size,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: _hovered ? Colors.white : _veryLightBlue,
                  border: Border.all(
                    color: _hovered ? AppTheme.accent : _softBlue,
                    width: 1.5,
                  ),
                ),
                child: Material(
                  type: MaterialType.transparency,
                  child: InkWell(
                    customBorder: const CircleBorder(),
                    onTap: _tap,
                    child: Center(
                      child: AssistantMascot(size: faceSize, mood: _mood),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
