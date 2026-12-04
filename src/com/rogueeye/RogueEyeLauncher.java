package com.rogueeye;

import javafx.application.Application;

/**
 * Pure-Java entry point for RogueEye.
 * Launching via a wrapper class that does not directly extend javafx.application.Application
 * allows running directly from Eclipse ("Run As -> Java Application") or CLI classpath
 * without requiring manual --module-path VM arguments.
 */
public class RogueEyeLauncher {

    public static void main(String[] args) {
        Application.launch(RogueEyeApp.class, args);
    }
}
