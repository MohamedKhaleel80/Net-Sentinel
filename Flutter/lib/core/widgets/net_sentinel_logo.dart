import 'package:flutter/material.dart';

/// The official NetSentinel mark, loaded from the supplied PNG asset.
///
/// The image is kept proportional with [BoxFit.contain] and retains its
/// transparency. Callers provide a display width; the logo is laid out in a
/// square box and letterboxed to preserve the source aspect ratio.
class NetSentinelLogo extends StatelessWidget {
  const NetSentinelLogo({super.key, this.width = 48, this.height});

  final double width;
  final double? height;

  @override
  Widget build(BuildContext context) => SizedBox(
    width: width,
    height: height ?? width,
    child: Image.asset(
      'assets/images/netsentinel_logo.png',
      fit: BoxFit.contain,
      alignment: Alignment.center,
      filterQuality: FilterQuality.high,
      semanticLabel: 'NetSentinel logo',
    ),
  );
}
