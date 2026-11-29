import * as authguard_ui from './authguard_ui_boundary'
import * as authguard_item from '../shared/authguard_menu_items'

export default function authguard_return_to_workspace_menu_item(authguard_props: authguard_ui.authguard_ui_props & authguard_item.authguard_return_menu_props) {
  return <authguard_ui.authguard_ui_boundary {...authguard_props} authguard_class_name="authguard-menu-host"><authguard_item.authguard_return_to_workspace_menu_item {...authguard_props}/></authguard_ui.authguard_ui_boundary>
}
