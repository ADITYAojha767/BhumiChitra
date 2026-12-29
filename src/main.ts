import 'leaflet/dist/leaflet.css';
import './styles/workbench.css';
import { mountBhumiChitraWorkbench } from './ui/app';

const appRoot = document.querySelector('#app');
if (appRoot instanceof HTMLElement) {
  void mountBhumiChitraWorkbench(appRoot);
}
