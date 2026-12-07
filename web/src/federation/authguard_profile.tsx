import * as boundary from './authguard_boundary'
import * as frame from './authguard_page_frame'
import { ProfilePage } from '../account/ProfilePage'

export default function AuthguardProfile(props: boundary.authguard_remote_props) {
  return <boundary.authguard_boundary {...props}><frame.authguard_page_frame authguard_on_return={props.authguard_on_return}><ProfilePage authguard_embedded/></frame.authguard_page_frame></boundary.authguard_boundary>
}
