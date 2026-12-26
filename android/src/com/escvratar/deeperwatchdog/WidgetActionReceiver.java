package com.escvratar.deeperwatchdog;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Internal non-exported receiver for widget button actions (prevents external apps from triggering actions). */
public class WidgetActionReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (WidgetHelper.ACTION_PANIC.equals(action)) {
            WidgetHelper.performPanic(context);
        } else if (WidgetHelper.ACTION_CHECK.equals(action)) {
            WidgetHelper.performCheck(context);
        } else if (WidgetHelper.ACTION_COMPARE.equals(action)) {
            WidgetHelper.performCompare(context);
        } else if (WidgetHelper.ACTION_CYCLE_APP.equals(action)) {
            String appKey = intent.getStringExtra("app");
            if (appKey != null && !appKey.isEmpty()) {
                WidgetHelper.cycleAppTunnel(context, appKey);
            }
        } else if (WidgetHelper.ACTION_REFRESH.equals(action)) {
            WidgetHelper.fetchAndUpdate(context);
        }
    }
}
