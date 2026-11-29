import * as authguard_ui from './authguard_ui_boundary'
import * as authguard_item from '../shared/Preferences'

export default function authguard_language_menu_item(authguard_props: authguard_ui.authguard_ui_props) {
  return <authguard_ui.authguard_ui_boundary {...authguard_props} authguard_class_name="authguard-menu-host"><authguard_item.authguard_language_menu_item/></authguard_ui.authguard_ui_boundary>
}
