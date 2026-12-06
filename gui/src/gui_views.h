/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_GUI_VIEWS_H
#define SMG_GUI_VIEWS_H

#include "gui_state.h"

void gui_apply_theme(void);
void gui_render(gpui_window_t *win, void *user_data);
bool gui_on_global_key(gpui_window_t *win, const gpui_event_t *ev, void *user_data);

#endif /* SMG_GUI_VIEWS_H */
