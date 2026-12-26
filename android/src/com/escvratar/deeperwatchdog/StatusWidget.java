package com.escvratar.deeperwatchdog;

import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.Context;

/** Full status widget provider with status indicator, latency, and panic/check buttons. */
public class StatusWidget extends AppWidgetProvider {

    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        WidgetHelper.updateAll(context);
        WidgetHelper.fetchAndUpdate(context);
    }
}
