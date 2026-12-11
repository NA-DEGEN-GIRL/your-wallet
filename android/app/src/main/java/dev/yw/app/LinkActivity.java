package dev.yw.app;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/**
 * The one exported component besides the launcher (spec/15 §12.2 ②, §18 68; 2026-12-11 A7-3, 주인 위임 결정(2026-11-26)):
 * a {@code VIEW} of a {@code wc:} link from another app. It ships off ({@code android:enabled="false"}); only the
 * WalletConnect panel's switch turns it on ({@link Screen#reportLinks}). It draws nothing (Theme.NoDisplay), takes only
 * the intent's data — never an extra, a clip, a stream or a flag — and only when it is a {@code wc:} link of at most
 * {@link PairLink#UNITS_MAX} printable ASCII units, hands it to {@link Screen#offerPairing} once, brings the wallet's
 * main screen up (only when that took it and no secret, approval or scanner window is open; 2026-12-11 A7-3 review) and
 * finishes. Rust only prefills the panel with it and says {@code 다른 앱이 열었습니다}; nothing pairs
 * until the person presses {@code 연결}. Any app can send such a link (the scheme has no owner): that is the surface the
 * switch adds.
 */
public final class LinkActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Intent intent = getIntent();
        // A restored instance (after a process kill) hands nothing over again.
        if (state == null && intent != null && Intent.ACTION_VIEW.equals(intent.getAction())
                && intent.getData() != null && "wc".equals(intent.getData().getScheme())) {
            String link = intent.getDataString();
            // 2026-12-11 A7-3 review: the main screen comes up only for a link taken (one a second) while no secret,
            // approval or scanner window is open (Screen#offerPairing); before, for every link.
            if (PairLink.shape(link) && App.loaded() && Screen.offerPairing(link, PairLink.FROM_APP)) {
                try {
                    startActivity(new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                } catch (RuntimeException refused) {
                    // The link is held; the person opens the wallet.
                }
            }
        }
        finish();
    }
}
