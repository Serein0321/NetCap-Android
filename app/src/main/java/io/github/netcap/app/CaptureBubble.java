package io.github.netcap.app;

import android.content.Context;
import android.graphics.*;
import android.os.Bundle;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.*;
import android.view.accessibility.AccessibilityNodeInfo;

/** Rounded capture overlay and inward-pointing edge tab. */
final class CaptureBubble extends View {
    private static final int HEIGHT = 48;
    private static final int CORNER = 13;
    private static final Typeface MEDIUM = Typeface.create("sans-serif-medium", Typeface.NORMAL);
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final ThemePalette theme;
    private BubbleState state;
    private int foldedSide;
    private int transitionSide, transitionNarrow;
    private float transitionReveal;
    private int drawAlpha = 255;
    private boolean clipEnabled, clipRecording;
    private Runnable clipAction;

    CaptureBubble(Context context) {
        super(context);
        theme = ThemeUi.palette(context);
        setFocusable(true);
        setClickable(true);
        setElevation(dp(5));
        setClipToOutline(true);
        setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View view, Outline outline) {
                int w = view.getWidth(), h = view.getHeight();
                int body = bodyWidth(w);
                int left = bodyLeft(w, body);
                outline.setRoundRect(left, 0, left + body, h, corner(body, h));
            }
        });
    }

    void setState(BubbleState value, int side, boolean enabled, boolean recording) {
        boolean sideChanged = foldedSide != side;
        boolean changed = state == null || sideChanged || clipEnabled != enabled
            || clipRecording != recording || state.mode != value.mode
            || state.expanded != value.expanded || state.attention != value.attention
            || side == 0 && value.expanded && (state.hasTiming != value.hasTiming
                || !state.clock.equals(value.clock) || !state.total.equals(value.total));
        state = value;
        foldedSide = side;
        clipEnabled = enabled;
        clipRecording = recording;
        if (sideChanged)
            invalidateOutline();
        String description = side == 0
            ? value.description + (recording ? " 子抓包进行中。" : "")
            : "展开抓包悬浮窗" + (recording ? "，子抓包进行中" : "");
        if (!TextUtils.equals(getContentDescription(), description))
            setContentDescription(description);
        if (changed)
            invalidate();
    }

    private float dp(float value) {
        return value * getResources().getDisplayMetrics().density;
    }

    private float corner(float width, float height) {
        return Math.min(dp(CORNER), Math.min(width, height) / 2f);
    }

    void setEdgeTransition(int side, int narrow, float reveal) {
        boolean outlineChanged = (transitionSide == 0) != (side == 0);
        transitionSide = side;
        transitionNarrow = narrow;
        transitionReveal = reveal;
        if (outlineChanged)
            invalidateOutline();
        invalidate();
    }

    private int bodyWidth(int width) {
        return foldedSide != 0 && transitionSide == 0 ? Math.min(width, foldedWidth()) : width;
    }

    private int bodyLeft(int width, int body) {
        return foldedSide < 0 ? width - body : 0;
    }

    int preferredHeight() {
        return Math.round(dp(HEIGHT));
    }

    int preferredWidth() {
        if (!expanded())
            return preferredHeight();
        int width = clipEnabled ? 144 : 104;
        float extra = Math.max(0, Math.min(1.3f, getResources().getConfiguration().fontScale) - 1);
        return Math.round(dp(width + 64 * extra));
    }

    int foldedWidth() {
        return Math.round(dp(28));
    }

    boolean expanded() {
        return state != null && state.expanded;
    }

    boolean showsCaptureStatus() {
        return expanded() && foldedSide == 0;
    }

    void setSubcaptureAction(Runnable action) {
        clipAction = action;
    }

    private float buttonStart(float width) {
        return width * (63f / 144);
    }

    boolean isSubcaptureButton(float x, int width) {
        return foldedSide == 0 && clipEnabled && x >= buttonStart(width);
    }

    private String clipActionLabel() {
        return clipRecording ? "停止子抓包" : "开始子抓包";
    }

    @Override
    public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
        super.onInitializeAccessibilityNodeInfo(info);
        if (foldedSide == 0 && clipEnabled)
            info.addAction(new AccessibilityNodeInfo.AccessibilityAction(
                R.id.subcapture_action, clipActionLabel()));
    }

    @Override
    public boolean performAccessibilityAction(int action, Bundle arguments) {
        if (action == R.id.subcapture_action && foldedSide == 0 && clipEnabled
            && clipAction != null) {
            clipAction.run();
            return true;
        }
        return super.performAccessibilityAction(action, arguments);
    }

    @Override
    protected void drawableStateChanged() {
        super.drawableStateChanged();
        invalidate();
    }

    private void fill(int color) {
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(color);
        paint.setAlpha(drawAlpha);
    }

    private void stroke(int color, float width) {
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(dp(width));
        paint.setStrokeCap(Paint.Cap.ROUND);
        paint.setColor(color);
        paint.setAlpha(drawAlpha);
    }

    private float prepareText(String text, float size, float maxWidth, int color, boolean timer) {
        fill(color);
        paint.setTypeface(timer ? MEDIUM : Typeface.DEFAULT);
        paint.setFontFeatureSettings(timer ? "tnum" : null);
        paint.setTextAlign(Paint.Align.LEFT);
        float scaled = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, size,
            getResources().getDisplayMetrics());
        paint.setTextSize(Math.min(scaled, dp(size * 1.3f)));
        float width = paint.measureText(text);
        if (width > maxWidth && maxWidth > 0) {
            paint.setTextSize(paint.getTextSize() * maxWidth / width);
            return paint.measureText(text);
        }
        return width;
    }

    private void drawText(Canvas canvas, String text, float left, float centerY) {
        canvas.drawText(text, left, centerY - (paint.ascent() + paint.descent()) / 2, paint);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        if (state == null)
            return;
        int w = getWidth(), body = bodyWidth(w), left = bodyLeft(w, body);
        float h = getHeight(), radius = corner(body, h);
        int mark = state.attention || state.mode == BubbleState.Mode.ERROR ? theme.warning
            : state.mode == BubbleState.Mode.RECORDING ? theme.outgoing
            : state.mode == BubbleState.Mode.IDLE ? theme.accent : theme.warning;
        int base = isPressed() ? ThemePalette.mix(theme.modal, theme.bg, .22) : theme.modal;
        fill(base);
        canvas.drawRoundRect(left, 0, left + body, h, radius, radius, paint);
        float inset = dp(.5f);
        stroke(ThemePalette.mix(theme.edge, theme.accent, isPressed() ? .44 : .22), 1);
        canvas.drawRoundRect(left + inset, inset, left + body - inset, h - inset,
            radius - inset, radius - inset, paint);
        if (transitionSide != 0) {
            drawTransition(canvas, w, h / 2, mark, base);
        } else if (foldedSide != 0) {
            drawFolded(canvas, left + body / 2f, h / 2, mark, foldedSide);
        } else {
            drawPanel(canvas, w, h / 2, mark, base);
        }
    }

    private void drawTransition(Canvas canvas, float width, float y, int mark, int base) {
        drawAlpha = Math.round(255 * Math.min(1, transitionReveal * 1.7f));
        if (drawAlpha > 0)
            drawPanel(canvas, width, y, mark, base);
        drawAlpha = Math.round(255 * Math.max(0, 1 - transitionReveal * 2.2f));
        if (drawAlpha > 0)
            drawFolded(canvas, transitionSide < 0 ? width - transitionNarrow / 2f
                : transitionNarrow / 2f, y, mark, transitionSide);
        drawAlpha = 255;
    }

    private void drawPanel(Canvas canvas, float width, float y, int mark, int base) {
        if (expanded())
            drawCapture(canvas, width, y, mark, base);
        else
            drawIdle(canvas, width / 2, y, mark);
    }

    private void chevron(Canvas canvas, float x, float y, int direction, float size) {
        float dx = direction * size / 2;
        canvas.drawLine(x - dx, y - size, x + dx, y, paint);
        canvas.drawLine(x + dx, y, x - dx, y + size, paint);
    }

    private void drawFolded(Canvas canvas, float x, float y, int mark, int side) {
        stroke(clipRecording ? theme.error : mark, 2.4f);
        chevron(canvas, x, y, -side, dp(6));
        if (clipRecording || state.attention) {
            fill(clipRecording ? theme.error : theme.warning);
            canvas.drawCircle(x, y - dp(14), dp(2), paint);
        }
    }

    private void drawIdle(Canvas canvas, float x, float y, int mark) {
        stroke(mark, 2);
        if (state.mode == BubbleState.Mode.ERROR) {
            canvas.drawLine(x, y - dp(7), x, y + dp(1), paint);
            fill(mark);
            canvas.drawCircle(x, y + dp(6), dp(1.25f), paint);
        } else {
            canvas.drawLine(x - dp(9), y - dp(4), x + dp(8), y - dp(4), paint);
            chevron(canvas, x + dp(6), y - dp(4), 1, dp(4));
            canvas.drawLine(x + dp(9), y + dp(4), x - dp(8), y + dp(4), paint);
            chevron(canvas, x - dp(6), y + dp(4), -1, dp(4));
            if (state.attention) {
                fill(theme.warning);
                canvas.drawCircle(x + dp(12), y - dp(12), dp(2.5f), paint);
            }
        }
    }

    private void drawCapture(Canvas canvas, float width, float y, int mark, int base) {
        float end = clipEnabled ? buttonStart(width) : width - dp(9);
        float left = dp(12), statusY = y;
        if (state.hasTiming) {
            float length = prepareText(state.clock, 16, end - left - dp(2), theme.text, true);
            drawText(canvas, state.clock, clipEnabled ? left : (width - length) / 2, y - dp(7));
            statusY = y + dp(10);
        }
        String status = state.mode == BubbleState.Mode.RECORDING ? state.total + " 包" : state.label;
        float length = prepareText(status, 11, end - left - dp(14), theme.muted, false);
        float dotLeft = clipEnabled ? left : (width - length - dp(10)) / 2;
        drawText(canvas, status, dotLeft + dp(10), statusY);
        fill(mark);
        canvas.drawCircle(dotLeft + dp(2.5f), statusY, dp(2.5f), paint);
        if (clipEnabled)
            drawClipButton(canvas, width, y, base);
    }

    private void drawClipButton(Canvas canvas, float width, float y, int base) {
        float left = buttonStart(width), right = width - dp(4), radius = dp(9);
        int ink = clipRecording ? theme.error : theme.accent;
        fill(ThemePalette.mix(base, ink, clipRecording ? .13 : .12));
        canvas.drawRoundRect(left, dp(4), right, 2 * y - dp(4), radius, radius, paint);
        String label = clipRecording ? clipActionLabel() : "子抓包";
        float gap = dp(14);
        float length = prepareText(label, 11, right - left - gap - dp(8), ink, false);
        float x = (left + right - length - gap) / 2;
        drawText(canvas, label, x + gap, y);
        if (clipRecording) {
            canvas.drawRoundRect(x, y - dp(4), x + dp(8), y + dp(4), dp(1.5f), dp(1.5f), paint);
        } else {
            stroke(ink, 1.5f);
            canvas.drawCircle(x + dp(4), y, dp(3.25f), paint);
        }
    }
}
