import * as ui from './authguard_ui_boundary'
import { authguard_profile_menu_item as ProfileMenuItem, type authguard_profile_menu_props } from '../shared/authguard_menu_items'

export default function AuthguardProfileMenuItem(props: ui.authguard_ui_props & authguard_profile_menu_props) {
  return <ui.authguard_ui_boundary {...props} authguard_class_name="authguard-menu-host"><ProfileMenuItem {...props}/></ui.authguard_ui_boundary>
}
